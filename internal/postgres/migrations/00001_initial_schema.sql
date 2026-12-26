-- +goose Up
-- +goose StatementBegin
-- Provider-neutral platform API: core database, milestone 1
-- Target: PostgreSQL 16 or later. Run as the owner role in an empty database.
--
-- Rules this file enforces in the database, not only in application code:
--   * one owner for each native object, across all tenants
--   * no overlapping scope claims and no conflicting published bindings
--   * tenant isolation through composite foreign keys and row-level security
--   * legal operation transitions, with no blind requeue after a submission
--   * append-only audit and a gap-free event feed
-- Provider tokens are never stored here. The vault belongs to the worker boundary.
--
-- Every API transaction must run:
--   SET LOCAL app.tenant_id = '...';  SET LOCAL app.principal_id = '...';
-- SET LOCAL is safe with transaction pooling. With no tenant set, no tenant rows are visible.


CREATE SCHEMA core;        -- tenants, principals and helpers
CREATE SCHEMA registry;    -- adapters, instances, claims and bindings
CREATE SCHEMA catalog;     -- teams, applications, components and environments
CREATE SCHEMA access;      -- roles, assignments, guardrails and ceilings
CREATE SCHEMA delegation;  -- connected accounts, without credentials
CREATE SCHEMA inventory;   -- searchable index, BASIC tier fields only
CREATE SCHEMA ledger;      -- operations, tasks, attempts and idempotency
CREATE SCHEMA events;      -- outbox and feed
CREATE SCHEMA audit;       -- append-only audit records

-- ---------------------------------------------------------------- roles
-- NOLOGIN group roles. Grant them to login roles during deployment.
DO $$
DECLARE r text;
BEGIN
  FOREACH r IN ARRAY ARRAY['platform_api', 'platform_operator', 'platform_catalog_importer', 'platform_system'] LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN EXECUTE format('CREATE ROLE %I NOLOGIN', r); END IF;
  END LOOP;
END $$;
-- platform_api               consumer and tenant administration requests; row-level security applies
-- platform_operator          installation administration; no access to tenant content
-- platform_catalog_importer  applies catalog snapshots; cannot classify environments
-- platform_system            worker API, dispatcher, event publisher and maintenance

-- ---------------------------------------------------------------- helpers
CREATE DOMAIN core.id AS text CHECK (VALUE ~ '^[A-Za-z0-9_-]{1,128}$');
CREATE DOMAIN core.permission_id AS text CHECK (VALUE ~ '^[a-z]+(\.[a-z][a-z-]*)+$');
CREATE DOMAIN core.sha256 AS text CHECK (VALUE ~ '^sha256:[0-9a-f]{64}$');
CREATE DOMAIN core.commit_sha AS text CHECK (VALUE ~ '^([0-9a-f]{40}|[0-9a-f]{64})$');

CREATE FUNCTION core.new_id(prefix text) RETURNS text LANGUAGE sql VOLATILE
  AS $$ SELECT prefix || '_' || replace(gen_random_uuid()::text, '-', '') $$;
CREATE FUNCTION core.current_tenant() RETURNS text LANGUAGE sql STABLE
  AS $$ SELECT NULLIF(current_setting('app.tenant_id', true), '') $$;
CREATE FUNCTION core.current_principal() RETURNS text LANGUAGE sql STABLE
  AS $$ SELECT NULLIF(current_setting('app.principal_id', true), '') $$;

CREATE FUNCTION core.touch() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  NEW.updated_at := now();
  NEW.revision := OLD.revision + 1;   -- returned as the ETag
  RETURN NEW;
END $$;

CREATE FUNCTION core.reject_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION '%.% is append-only', TG_TABLE_SCHEMA, TG_TABLE_NAME USING ERRCODE = 'restrict_violation';
END $$;

-- ---------------------------------------------------------------- core
CREATE TABLE core.tenants (
  id           core.id PRIMARY KEY DEFAULT core.new_id('ten'),
  display_name text NOT NULL,
  state        text NOT NULL DEFAULT 'ACTIVE' CHECK (state IN ('ACTIVE', 'SUSPENDED')),
  created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE core.principals (
  id           core.id PRIMARY KEY DEFAULT core.new_id('prn'),
  type         text NOT NULL CHECK (type IN ('USER', 'SERVICE')),
  issuer       text NOT NULL,
  subject      text NOT NULL,
  display_name text NOT NULL,
  state        text NOT NULL DEFAULT 'ACTIVE' CHECK (state IN ('ACTIVE', 'DISABLED')),
  created_at   timestamptz NOT NULL DEFAULT now(),
  UNIQUE (issuer, subject)
);

CREATE TABLE core.tenant_members (
  tenant_id    core.id NOT NULL REFERENCES core.tenants,
  principal_id core.id NOT NULL REFERENCES core.principals,
  PRIMARY KEY (tenant_id, principal_id)
);
CREATE INDEX ON core.tenant_members (principal_id);

-- ---------------------------------------------------------------- registry
CREATE TABLE registry.implementations (
  id                core.id PRIMARY KEY DEFAULT core.new_id('impl'),
  implementation_id text NOT NULL,
  version           text NOT NULL,
  package_digest    core.sha256 NOT NULL UNIQUE,
  manifest          jsonb NOT NULL CHECK (jsonb_typeof(manifest) = 'object'),
  state             text NOT NULL DEFAULT 'APPROVED' CHECK (state IN ('APPROVED', 'WITHDRAWN')),
  created_at        timestamptz NOT NULL DEFAULT now(),
  UNIQUE (implementation_id, version)
);
CREATE FUNCTION registry.keep_implementation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF (to_jsonb(NEW) - 'state') IS DISTINCT FROM (to_jsonb(OLD) - 'state') THEN
    RAISE EXCEPTION 'approved implementations are immutable' USING ERRCODE = 'restrict_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER keep BEFORE UPDATE ON registry.implementations FOR EACH ROW EXECUTE FUNCTION registry.keep_implementation();

CREATE TABLE registry.instances (
  id                      core.id PRIMARY KEY DEFAULT core.new_id('inst'),
  implementation_id       text NOT NULL,
  implementation_version  text NOT NULL,
  display_name            text NOT NULL,
  base_url                text NOT NULL CHECK (base_url ~ '^https://'),
  worker_zone             text NOT NULL,
  owner_tenant_id         core.id REFERENCES core.tenants,        -- NULL means shared
  labels                  text[] NOT NULL DEFAULT '{}',
  collector_vault_ref     text NOT NULL,                          -- opaque reference, never a secret
  executor_vault_ref      text,
  state                   text NOT NULL DEFAULT 'REGISTERED' CHECK (state IN ('REGISTERED', 'DISCOVERING', 'ACTIVE', 'SUSPENDED', 'RETIRED')),
  health                  text NOT NULL DEFAULT 'UNKNOWN' CHECK (health IN ('HEALTHY', 'DEGRADED', 'UNAVAILABLE', 'UNKNOWN')),
  health_at               timestamptz,
  created_at              timestamptz NOT NULL DEFAULT now(),
  updated_at              timestamptz NOT NULL DEFAULT now(),
  revision                bigint NOT NULL DEFAULT 1,
  FOREIGN KEY (implementation_id, implementation_version) REFERENCES registry.implementations (implementation_id, version)
);
CREATE INDEX ON registry.instances (owner_tenant_id);

CREATE TABLE registry.instance_methods (
  instance_id core.id NOT NULL REFERENCES registry.instances ON DELETE CASCADE,
  method      text NOT NULL CHECK (method IN ('USER_OAUTH', 'USER_OIDC', 'USER_ENROLLED_TOKEN', 'SERVICE', 'AUTOMATION')),
  position    smallint NOT NULL CHECK (position > 0),
  PRIMARY KEY (instance_id, method),
  UNIQUE (instance_id, position) DEFERRABLE INITIALLY DEFERRED
);

CREATE TABLE registry.instance_capabilities (
  instance_id      core.id NOT NULL REFERENCES registry.instances ON DELETE CASCADE,
  capability       core.permission_id NOT NULL,
  enabled          boolean NOT NULL,
  service_identity text NOT NULL DEFAULT 'DENY' CHECK (service_identity IN ('DENY', 'ALLOW')),
  PRIMARY KEY (instance_id, capability)
);

CREATE TABLE registry.scope_claims (
  id               core.id PRIMARY KEY DEFAULT core.new_id('clm'),
  instance_id      core.id NOT NULL REFERENCES registry.instances,
  tenant_id        core.id NOT NULL REFERENCES core.tenants,
  native_scope     text NOT NULL,
  -- Canonical form from the adapter: provider case rules applied, leading and trailing slash.
  scope_path       text NOT NULL CHECK (scope_path ~ '^/([^/]+/)*$'),
  detail_check_override_allowed boolean NOT NULL DEFAULT true,
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now(),
  revision         bigint NOT NULL DEFAULT 1,
  UNIQUE (instance_id, scope_path)
);
CREATE INDEX ON registry.scope_claims (tenant_id, instance_id);

CREATE FUNCTION registry.check_scope_claim() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE owner text;
BEGIN
  -- The row lock serializes claims on one instance, so two transactions cannot both pass.
  SELECT owner_tenant_id INTO owner FROM registry.instances WHERE id = NEW.instance_id FOR UPDATE;
  IF owner IS NOT NULL AND owner <> NEW.tenant_id THEN
    RAISE EXCEPTION 'instance belongs to another tenant' USING ERRCODE = 'check_violation';
  END IF;
  IF EXISTS (SELECT 1 FROM registry.scope_claims c
             WHERE c.instance_id = NEW.instance_id AND c.id <> NEW.id
               AND (starts_with(c.scope_path, NEW.scope_path) OR starts_with(NEW.scope_path, c.scope_path))) THEN
    RAISE EXCEPTION 'SCOPE_OVERLAP' USING ERRCODE = 'exclusion_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER no_overlap BEFORE INSERT OR UPDATE OF instance_id, tenant_id, scope_path ON registry.scope_claims
  FOR EACH ROW EXECUTE FUNCTION registry.check_scope_claim();

CREATE TABLE registry.detail_check_overrides (
  id          core.id PRIMARY KEY DEFAULT core.new_id('dco'),
  instance_id core.id NOT NULL REFERENCES registry.instances,
  capability  core.permission_id NOT NULL,
  reason      text NOT NULL CHECK (length(btrim(reason)) > 0),
  created_by  core.id NOT NULL REFERENCES core.principals,
  expires_at  timestamptz NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  revision    bigint NOT NULL DEFAULT 1,
  UNIQUE (instance_id, capability),
  CHECK (expires_at > created_at)
);

-- ---------------------------------------------------------------- catalog
CREATE TABLE catalog.sources (
  id                     core.id PRIMARY KEY DEFAULT core.new_id('csrc'),
  tenant_id              core.id NOT NULL REFERENCES core.tenants,
  display_name           text NOT NULL,
  publisher_principal_id core.id NOT NULL REFERENCES core.principals,
  active                 boolean NOT NULL,
  removal_hold_percent   smallint NOT NULL DEFAULT 10 CHECK (removal_hold_percent BETWEEN 1 AND 100),
  created_at             timestamptz NOT NULL DEFAULT now(),
  updated_at             timestamptz NOT NULL DEFAULT now(),
  revision               bigint NOT NULL DEFAULT 1,
  UNIQUE (tenant_id, id)
);
CREATE UNIQUE INDEX one_active_source ON catalog.sources (tenant_id) WHERE active;

CREATE TABLE catalog.snapshots (
  id              core.id PRIMARY KEY DEFAULT core.new_id('snap'),
  tenant_id       core.id NOT NULL,
  source_id       core.id NOT NULL,
  source_revision text NOT NULL,
  content_digest  core.sha256 NOT NULL,
  content         jsonb NOT NULL,
  status          text NOT NULL DEFAULT 'VALIDATING' CHECK (status IN ('VALIDATING', 'ACTIVE', 'ACTIVE_WITH_HOLDS', 'HELD', 'REJECTED', 'SUPERSEDED')),
  counts          jsonb NOT NULL DEFAULT '{}',
  rejections      jsonb NOT NULL DEFAULT '[]',
  created_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (source_id, source_revision),
  FOREIGN KEY (tenant_id, source_id) REFERENCES catalog.sources (tenant_id, id)
);
CREATE UNIQUE INDEX one_active_snapshot ON catalog.snapshots (source_id) WHERE status IN ('ACTIVE', 'ACTIVE_WITH_HOLDS');

CREATE TABLE catalog.teams (
  id                core.id PRIMARY KEY DEFAULT core.new_id('team'),
  tenant_id         core.id NOT NULL REFERENCES core.tenants,
  external_key      text NOT NULL,
  display_name      text NOT NULL,
  membership_source text NOT NULL CHECK (membership_source IN ('IDENTITY_PROVIDER', 'CATALOG')),
  idp_group_id      text,
  created_at        timestamptz NOT NULL DEFAULT now(),
  updated_at        timestamptz NOT NULL DEFAULT now(),
  revision          bigint NOT NULL DEFAULT 1,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, external_key),
  CHECK ((membership_source = 'IDENTITY_PROVIDER') = (idp_group_id IS NOT NULL))
);

-- Members of CATALOG teams only. PENDING rows wait for a protected-change decision and grant nothing.
CREATE TABLE catalog.team_members (
  tenant_id    core.id NOT NULL,
  team_id      core.id NOT NULL,
  principal_id core.id NOT NULL REFERENCES core.principals,
  state        text NOT NULL CHECK (state IN ('PENDING', 'ACTIVE')),
  PRIMARY KEY (team_id, principal_id),
  FOREIGN KEY (tenant_id, team_id) REFERENCES catalog.teams (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON catalog.team_members (principal_id) WHERE state = 'ACTIVE';

CREATE TABLE catalog.applications (
  id           core.id PRIMARY KEY DEFAULT core.new_id('app'),
  tenant_id    core.id NOT NULL REFERENCES core.tenants,
  external_key text NOT NULL,
  display_name text NOT NULL,
  description  text,
  state        text NOT NULL DEFAULT 'ACTIVE' CHECK (state IN ('ACTIVE', 'RETIRED')),
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now(),
  revision     bigint NOT NULL DEFAULT 1,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, external_key)
);

CREATE TABLE catalog.components (
  id               core.id PRIMARY KEY DEFAULT core.new_id('comp'),
  tenant_id        core.id NOT NULL,
  application_id   core.id NOT NULL,
  owner_team_id    core.id NOT NULL,
  external_key     text NOT NULL,
  display_name     text NOT NULL,
  description      text,
  lifecycle        text NOT NULL CHECK (lifecycle IN ('EXPERIMENTAL', 'PRODUCTION', 'DEPRECATED', 'RETIRED')),
  catalog_revision text NOT NULL,
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now(),
  revision         bigint NOT NULL DEFAULT 1,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, external_key),
  FOREIGN KEY (tenant_id, application_id) REFERENCES catalog.applications (tenant_id, id),
  FOREIGN KEY (tenant_id, owner_team_id) REFERENCES catalog.teams (tenant_id, id)
);
CREATE INDEX ON catalog.components (tenant_id, application_id);
CREATE INDEX ON catalog.components (tenant_id, owner_team_id);

CREATE TABLE catalog.environments (
  id             core.id PRIMARY KEY DEFAULT core.new_id('env'),
  tenant_id      core.id NOT NULL REFERENCES core.tenants,
  external_key   text NOT NULL,
  display_name   text NOT NULL,
  region         text,
  classification text NOT NULL DEFAULT 'UNCLASSIFIED' CHECK (classification IN ('UNCLASSIFIED', 'NON_PRODUCTION', 'PRODUCTION')),
  classified_by  core.id REFERENCES core.principals,
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now(),
  revision       bigint NOT NULL DEFAULT 1,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, external_key),
  CHECK ((classification = 'UNCLASSIFIED') = (classified_by IS NULL))
);

CREATE TABLE catalog.protected_changes (
  id           core.id PRIMARY KEY DEFAULT core.new_id('pchg'),
  tenant_id    core.id NOT NULL REFERENCES core.tenants,
  snapshot_id  core.id,
  kind         text NOT NULL CHECK (kind IN ('COMPONENT_OWNER', 'COMPONENT_APPLICATION', 'TEAM_MEMBERSHIP_SOURCE', 'TEAM_MEMBER_ADDED', 'LARGE_REMOVAL')),
  subject_kind text NOT NULL,
  subject_id   core.id NOT NULL,
  summary      text NOT NULL,
  change       jsonb NOT NULL,
  access_added core.permission_id[] NOT NULL DEFAULT '{}',
  digest       core.sha256 NOT NULL,
  status       text NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'STALE', 'EXPIRED')),
  requested_by core.id NOT NULL REFERENCES core.principals,
  created_at   timestamptz NOT NULL DEFAULT now(),
  expires_at   timestamptz NOT NULL,
  UNIQUE (tenant_id, id),
  UNIQUE (id, digest),
  FOREIGN KEY (tenant_id, snapshot_id) REFERENCES catalog.snapshots (tenant_id, id)
);
CREATE INDEX ON catalog.protected_changes (tenant_id, created_at DESC, id DESC) WHERE status = 'PENDING';

CREATE TABLE catalog.protected_change_decisions (
  id                  core.id PRIMARY KEY DEFAULT core.new_id('pdec'),
  tenant_id           core.id NOT NULL,
  protected_change_id core.id NOT NULL UNIQUE,
  digest              core.sha256 NOT NULL,
  decision            text NOT NULL CHECK (decision IN ('APPROVE', 'REJECT')),
  reason              text,
  decided_by          core.id NOT NULL REFERENCES core.principals,
  created_at          timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, protected_change_id) REFERENCES catalog.protected_changes (tenant_id, id),
  FOREIGN KEY (protected_change_id, digest) REFERENCES catalog.protected_changes (id, digest)  -- decision binds to what was reviewed
);
CREATE FUNCTION catalog.apply_decision() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE c catalog.protected_changes;
BEGIN
  SELECT * INTO c FROM catalog.protected_changes WHERE id = NEW.protected_change_id FOR UPDATE;
  IF c.status <> 'PENDING' OR c.expires_at <= now() THEN RAISE EXCEPTION 'CHANGE_STALE' USING ERRCODE = 'check_violation'; END IF;
  IF c.requested_by = NEW.decided_by THEN RAISE EXCEPTION 'SELF_GRANT' USING ERRCODE = 'check_violation'; END IF;
  UPDATE catalog.protected_changes SET status = CASE NEW.decision WHEN 'APPROVE' THEN 'APPROVED' ELSE 'REJECTED' END WHERE id = c.id;
  RETURN NEW;
END $$;
CREATE TRIGGER decide BEFORE INSERT ON catalog.protected_change_decisions FOR EACH ROW EXECUTE FUNCTION catalog.apply_decision();
CREATE TRIGGER append_only BEFORE UPDATE OR DELETE ON catalog.protected_change_decisions FOR EACH ROW EXECUTE FUNCTION core.reject_change();

-- ---------------------------------------------------------------- bindings
CREATE TABLE registry.bindings (
  id             core.id PRIMARY KEY DEFAULT core.new_id('bind'),
  tenant_id      core.id NOT NULL REFERENCES core.tenants,
  capability     core.permission_id NOT NULL,
  scope_class    text NOT NULL,
  target_id      core.id,
  component_id   core.id,
  environment_id core.id,
  region         text,
  instance_id    core.id NOT NULL REFERENCES registry.instances,
  state          text NOT NULL DEFAULT 'PUBLISHED' CHECK (state IN ('PUBLISHED', 'RETIRED')),
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now(),
  revision       bigint NOT NULL DEFAULT 1,
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, component_id) REFERENCES catalog.components (tenant_id, id),
  FOREIGN KEY (tenant_id, environment_id) REFERENCES catalog.environments (tenant_id, id),
  CONSTRAINT scope_shape CHECK (
    (target_id IS NOT NULL, component_id IS NOT NULL, environment_id IS NOT NULL, region IS NOT NULL) =
    CASE scope_class
      WHEN 'TARGET'                THEN (true,  false, false, false)
      WHEN 'COMPONENT_ENVIRONMENT' THEN (false, true,  true,  false)
      WHEN 'COMPONENT'             THEN (false, true,  false, false)
      WHEN 'ENVIRONMENT_REGION'    THEN (false, false, true,  true)
      WHEN 'ENVIRONMENT'           THEN (false, false, true,  false)
      WHEN 'TENANT_DEFAULT'        THEN (false, false, false, false)
    END),
  CONSTRAINT scope_class_known CHECK (scope_class IN ('TARGET', 'COMPONENT_ENVIRONMENT', 'COMPONENT', 'ENVIRONMENT_REGION', 'ENVIRONMENT', 'TENANT_DEFAULT'))
);
-- One published route per scope. NULLS NOT DISTINCT makes tenant defaults collide too.
CREATE UNIQUE INDEX one_published_binding ON registry.bindings
  (tenant_id, capability, scope_class, target_id, component_id, environment_id, region) NULLS NOT DISTINCT WHERE state = 'PUBLISHED';
CREATE INDEX ON registry.bindings (instance_id);

CREATE FUNCTION registry.check_binding() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF NEW.state = 'PUBLISHED' THEN
    IF NOT EXISTS (SELECT 1 FROM registry.instances i WHERE i.id = NEW.instance_id AND i.state <> 'RETIRED'
                   AND (i.owner_tenant_id = NEW.tenant_id OR EXISTS (SELECT 1 FROM registry.scope_claims c WHERE c.instance_id = i.id AND c.tenant_id = NEW.tenant_id))) THEN
      RAISE EXCEPTION 'INSTANCE_NOT_AVAILABLE_TO_TENANT' USING ERRCODE = 'check_violation';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM registry.instance_capabilities k WHERE k.instance_id = NEW.instance_id AND k.capability = NEW.capability AND k.enabled) THEN
      RAISE EXCEPTION 'CAPABILITY_UNSUPPORTED' USING ERRCODE = 'check_violation';
    END IF;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER available BEFORE INSERT OR UPDATE ON registry.bindings FOR EACH ROW EXECUTE FUNCTION registry.check_binding();

CREATE TABLE registry.placement_constraints (
  id                         core.id PRIMARY KEY DEFAULT core.new_id('pcon'),
  tenant_id                  core.id REFERENCES core.tenants,   -- NULL means set by the operator for every tenant
  display_name               text NOT NULL,
  capabilities               core.permission_id[] NOT NULL CHECK (cardinality(capabilities) > 0),
  environment_classification text CHECK (environment_classification IN ('NON_PRODUCTION', 'PRODUCTION')),
  required_instance_labels   text[] NOT NULL CHECK (cardinality(required_instance_labels) > 0),
  created_at                 timestamptz NOT NULL DEFAULT now(),
  updated_at                 timestamptz NOT NULL DEFAULT now(),
  revision                   bigint NOT NULL DEFAULT 1
);

CREATE TABLE registry.routing_evaluations (
  id         core.id PRIMARY KEY DEFAULT core.new_id('rev'),
  tenant_id  core.id NOT NULL REFERENCES core.tenants,
  request    jsonb NOT NULL,
  result     jsonb NOT NULL,
  created_by core.id NOT NULL REFERENCES core.principals,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL
);

-- ---------------------------------------------------------------- access
CREATE TABLE access.permissions (
  id               core.permission_id PRIMARY KEY,
  description      text NOT NULL,
  domain           text NOT NULL,
  tier             text NOT NULL CHECK (tier IN ('BASIC', 'DETAIL', 'CONTENT', 'WRITE', 'ADMINISTRATION')),
  risk             text NOT NULL CHECK (risk IN ('LOW', 'MEDIUM', 'HIGH')),
  authority        text NOT NULL CHECK (authority IN ('TENANT', 'INSTALLATION')),
  contract_version text NOT NULL
);

CREATE TABLE access.roles (
  id             core.id PRIMARY KEY DEFAULT core.new_id('role'),
  tenant_id      core.id REFERENCES core.tenants,               -- NULL means a read-only system role
  application_id core.id,
  display_name   text NOT NULL,
  description    text,
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now(),
  revision       bigint NOT NULL DEFAULT 1,
  CHECK (application_id IS NULL OR tenant_id IS NOT NULL),
  FOREIGN KEY (tenant_id, application_id) REFERENCES catalog.applications (tenant_id, id)
);
CREATE UNIQUE INDEX role_name ON access.roles (tenant_id, application_id, lower(display_name)) NULLS NOT DISTINCT;

CREATE TABLE access.role_permissions (
  role_id       core.id NOT NULL REFERENCES access.roles ON DELETE CASCADE,
  permission_id core.permission_id NOT NULL REFERENCES access.permissions,  -- a wildcard cannot satisfy this
  PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE access.role_assignments (
  id                core.id PRIMARY KEY DEFAULT core.new_id('asg'),
  tenant_id         core.id NOT NULL REFERENCES core.tenants,
  role_id           core.id NOT NULL REFERENCES access.roles,
  assignee_type     text NOT NULL CHECK (assignee_type IN ('PRINCIPAL', 'GROUP', 'TEAM')),
  principal_id      core.id REFERENCES core.principals,
  idp_group_id      text,
  team_id           core.id,
  scope_type        text NOT NULL CHECK (scope_type IN ('TENANT', 'APPLICATION', 'COMPONENT', 'ENVIRONMENT', 'COMPONENT_ENVIRONMENT')),
  application_id    core.id,
  component_id      core.id,
  environment_id    core.id,
  conditions        jsonb CHECK (conditions IS NULL OR jsonb_typeof(conditions) = 'object'),
  state             text NOT NULL DEFAULT 'ACTIVE' CHECK (state IN ('ACTIVE', 'SUSPENDED', 'EXPIRED')),
  suspension_reason text,
  reason            text,
  expires_at        timestamptz,
  created_by        core.id NOT NULL REFERENCES core.principals,
  created_at        timestamptz NOT NULL DEFAULT now(),
  updated_at        timestamptz NOT NULL DEFAULT now(),
  revision          bigint NOT NULL DEFAULT 1,
  FOREIGN KEY (tenant_id, team_id) REFERENCES catalog.teams (tenant_id, id),
  FOREIGN KEY (tenant_id, application_id) REFERENCES catalog.applications (tenant_id, id),
  FOREIGN KEY (tenant_id, component_id) REFERENCES catalog.components (tenant_id, id),
  FOREIGN KEY (tenant_id, environment_id) REFERENCES catalog.environments (tenant_id, id),
  CONSTRAINT assignee_shape CHECK ((principal_id IS NOT NULL, idp_group_id IS NOT NULL, team_id IS NOT NULL) = (assignee_type = 'PRINCIPAL', assignee_type = 'GROUP', assignee_type = 'TEAM')),
  CONSTRAINT assignment_scope_shape CHECK ((application_id IS NOT NULL, component_id IS NOT NULL, environment_id IS NOT NULL) =
    (scope_type = 'APPLICATION', scope_type IN ('COMPONENT', 'COMPONENT_ENVIRONMENT'), scope_type IN ('ENVIRONMENT', 'COMPONENT_ENVIRONMENT'))),
  -- Direct self-grants stop here. Self-grants through a group or team are checked by the API.
  CONSTRAINT no_self_grant CHECK (principal_id IS NULL OR principal_id <> created_by)
);
CREATE INDEX ON access.role_assignments (tenant_id, principal_id) WHERE state = 'ACTIVE';
CREATE INDEX ON access.role_assignments (tenant_id, idp_group_id) WHERE state = 'ACTIVE';
CREATE INDEX ON access.role_assignments (tenant_id, team_id) WHERE state = 'ACTIVE';
CREATE INDEX ON access.role_assignments (role_id);

CREATE FUNCTION access.check_assignment_role() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE r access.roles;
BEGIN
  SELECT * INTO r FROM access.roles WHERE id = NEW.role_id;
  IF r.tenant_id IS NOT NULL AND r.tenant_id <> NEW.tenant_id THEN RAISE EXCEPTION 'role belongs to another tenant' USING ERRCODE = 'check_violation'; END IF;
  IF r.application_id IS NOT NULL AND r.application_id IS DISTINCT FROM COALESCE(NEW.application_id,
       (SELECT c.application_id FROM catalog.components c WHERE c.id = NEW.component_id)) THEN
    RAISE EXCEPTION 'application role used outside its application' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER role_fits BEFORE INSERT OR UPDATE ON access.role_assignments FOR EACH ROW EXECUTE FUNCTION access.check_assignment_role();

CREATE TABLE access.guardrails (
  id             core.id PRIMARY KEY DEFAULT core.new_id('grd'),
  tenant_id      core.id REFERENCES core.tenants,               -- NULL means set by the operator for every tenant
  display_name   text NOT NULL,
  permissions    core.permission_id[] NOT NULL CHECK (cardinality(permissions) > 0),
  scope          jsonb NOT NULL,
  deny_when      jsonb NOT NULL,
  reason         text NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now(),
  revision       bigint NOT NULL DEFAULT 1
);

CREATE TABLE access.delegation_ceilings (
  tenant_id      core.id NOT NULL,
  application_id core.id PRIMARY KEY,
  permissions    core.permission_id[] NOT NULL DEFAULT '{}',
  updated_at     timestamptz NOT NULL DEFAULT now(),
  revision       bigint NOT NULL DEFAULT 1,
  FOREIGN KEY (tenant_id, application_id) REFERENCES catalog.applications (tenant_id, id) ON DELETE CASCADE
);
CREATE TABLE access.application_administrators (
  tenant_id      core.id NOT NULL,
  application_id core.id NOT NULL,
  principal_id   core.id NOT NULL REFERENCES core.principals,
  appointed_by   core.id NOT NULL REFERENCES core.principals,
  PRIMARY KEY (application_id, principal_id),
  FOREIGN KEY (tenant_id, application_id) REFERENCES catalog.applications (tenant_id, id) ON DELETE CASCADE,
  CHECK (principal_id <> appointed_by)
);
-- Every application starts with an empty ceiling.
CREATE FUNCTION access.add_ceiling() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  INSERT INTO access.delegation_ceilings (tenant_id, application_id) VALUES (NEW.tenant_id, NEW.id);
  RETURN NULL;
END $$;
CREATE TRIGGER add_ceiling AFTER INSERT ON catalog.applications FOR EACH ROW EXECUTE FUNCTION access.add_ceiling();

-- ---------------------------------------------------------------- delegation
CREATE TABLE delegation.grants (
  id                    core.id PRIMARY KEY DEFAULT core.new_id('grant'),
  tenant_id             core.id NOT NULL REFERENCES core.tenants,
  principal_id          core.id NOT NULL REFERENCES core.principals,
  instance_id           core.id NOT NULL REFERENCES registry.instances,
  method                text NOT NULL CHECK (method IN ('USER_OAUTH', 'USER_OIDC', 'USER_ENROLLED_TOKEN')),
  provider_account_id   text NOT NULL,
  provider_account_name text NOT NULL,
  provider_scopes       text[] NOT NULL DEFAULT '{}',
  vault_ref             text NOT NULL,                          -- opaque reference, never a token
  state                 text NOT NULL DEFAULT 'ACTIVE' CHECK (state IN ('ACTIVE', 'REAUTH_REQUIRED', 'SUSPENDED', 'REVOKED')),
  is_default            boolean NOT NULL DEFAULT false,
  expires_at            timestamptz,
  created_at            timestamptz NOT NULL DEFAULT now(),
  updated_at            timestamptz NOT NULL DEFAULT now(),
  revision              bigint NOT NULL DEFAULT 1,
  UNIQUE (tenant_id, id),
  CHECK (NOT (is_default AND state = 'REVOKED'))
);
CREATE UNIQUE INDEX one_grant_per_method ON delegation.grants (tenant_id, principal_id, instance_id, method) WHERE state <> 'REVOKED';
CREATE UNIQUE INDEX one_default_grant ON delegation.grants (tenant_id, principal_id, instance_id) WHERE is_default;
CREATE INDEX ON delegation.grants (instance_id);

CREATE TABLE delegation.enrollment_sessions (
  id           core.id PRIMARY KEY DEFAULT core.new_id('enr'),
  tenant_id    core.id NOT NULL REFERENCES core.tenants,
  principal_id core.id NOT NULL REFERENCES core.principals,
  instance_id  core.id NOT NULL REFERENCES registry.instances,
  method       text,
  return_url   text,
  secret_hash  bytea NOT NULL UNIQUE,                           -- the URL secret itself is never stored
  status       text NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'COMPLETED', 'FAILED', 'EXPIRED')),
  grant_id     core.id,
  created_at   timestamptz NOT NULL DEFAULT now(),
  expires_at   timestamptz NOT NULL,
  FOREIGN KEY (tenant_id, grant_id) REFERENCES delegation.grants (tenant_id, id),
  CHECK ((status = 'COMPLETED') = (grant_id IS NOT NULL))
);

-- ---------------------------------------------------------------- inventory
-- No column here may hold DETAIL or CONTENT data: no branch names, commit messages, inputs or people.
CREATE TABLE inventory.resources (
  id                    core.id PRIMARY KEY,
  kind                  text NOT NULL CHECK (kind IN ('SOURCE_REPOSITORY', 'PIPELINE')),
  tenant_id             core.id REFERENCES core.tenants,        -- NULL until a scope claim covers it; operators only
  instance_id           core.id NOT NULL REFERENCES registry.instances,
  native_id             text,                                   -- NULL only while a created object awaits its provider
  native_url            text CHECK (native_url ~ '^https://'),
  display_name          text NOT NULL,
  mapping_status        text NOT NULL DEFAULT 'UNASSIGNED' CHECK (mapping_status IN ('UNASSIGNED', 'AMBIGUOUS', 'MAPPED')),
  origin                text NOT NULL DEFAULT 'PROVIDER' CHECK (origin IN ('PLATFORM', 'PROVIDER')),
  source_revision       text,
  observed_at           timestamptz,
  deleted_at            timestamptz,
  created_at            timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (id, kind),
  UNIQUE (instance_id, kind, native_id),                        -- one owner across every tenant
  CHECK (native_id IS NOT NULL OR origin = 'PLATFORM'),
  CHECK (mapping_status <> 'MAPPED' OR tenant_id IS NOT NULL)
);
CREATE INDEX ON inventory.resources (tenant_id, kind, created_at DESC, id DESC) WHERE deleted_at IS NULL;

CREATE TABLE inventory.pipelines (
  resource_id           core.id PRIMARY KEY,
  kind                  text NOT NULL DEFAULT 'PIPELINE' CHECK (kind = 'PIPELINE'),
  repository_id         core.id REFERENCES inventory.resources,
  status                text NOT NULL CHECK (status IN ('PROVISIONING', 'ACTIVE', 'DISABLED', 'RETIRED', 'UNKNOWN')),
  revision_guarantee    text NOT NULL CHECK (revision_guarantee IN ('EXACT', 'VERIFIED', 'UNSUPPORTED')),
  input_schema_status   text NOT NULL DEFAULT 'UNKNOWN' CHECK (input_schema_status IN ('KNOWN', 'NONE', 'UNKNOWN')),
  input_schema_revision text,
  input_schema          jsonb,
  FOREIGN KEY (resource_id, kind) REFERENCES inventory.resources (id, kind) ON DELETE CASCADE,
  CHECK ((input_schema_status = 'KNOWN') = (input_schema IS NOT NULL AND input_schema_revision IS NOT NULL))
);

-- A repository can serve several components. A pipeline has one mapping.
CREATE TABLE inventory.resource_mappings (
  id             core.id PRIMARY KEY DEFAULT core.new_id('map'),
  tenant_id      core.id NOT NULL,
  resource_id    core.id NOT NULL,
  resource_kind  text NOT NULL,
  component_id   core.id NOT NULL,
  environment_id core.id,
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now(),
  revision       bigint NOT NULL DEFAULT 1,
  UNIQUE (resource_id, component_id),
  FOREIGN KEY (tenant_id, resource_id) REFERENCES inventory.resources (tenant_id, id),
  FOREIGN KEY (resource_id, resource_kind) REFERENCES inventory.resources (id, kind),
  FOREIGN KEY (tenant_id, component_id) REFERENCES catalog.components (tenant_id, id),
  FOREIGN KEY (tenant_id, environment_id) REFERENCES catalog.environments (tenant_id, id)
);
CREATE UNIQUE INDEX one_pipeline_mapping ON inventory.resource_mappings (resource_id) WHERE resource_kind = 'PIPELINE';
CREATE INDEX ON inventory.resource_mappings (tenant_id, component_id);

-- A row here means restricted. An unmapped resource is treated as restricted as well.
CREATE TABLE inventory.resource_restrictions (
  id          core.id PRIMARY KEY DEFAULT core.new_id('rst'),
  tenant_id   core.id NOT NULL,
  resource_id core.id NOT NULL UNIQUE,
  reason      text NOT NULL,
  created_by  core.id NOT NULL REFERENCES core.principals,
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  revision    bigint NOT NULL DEFAULT 1,
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, resource_id) REFERENCES inventory.resources (tenant_id, id)
);
CREATE TABLE inventory.restriction_exceptions (
  tenant_id      core.id NOT NULL,
  restriction_id core.id NOT NULL,
  principal_id   core.id NOT NULL REFERENCES core.principals,
  expires_at     timestamptz NOT NULL,
  PRIMARY KEY (restriction_id, principal_id),
  FOREIGN KEY (tenant_id, restriction_id) REFERENCES inventory.resource_restrictions (tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE inventory.commits (
  id            core.id PRIMARY KEY DEFAULT core.new_id('cmt'),
  tenant_id     core.id NOT NULL,
  repository_id core.id NOT NULL,
  sha           core.commit_sha NOT NULL,
  committed_at  timestamptz NOT NULL,
  native_url    text CHECK (native_url ~ '^https://'),
  observed_at   timestamptz NOT NULL,
  UNIQUE (repository_id, sha),
  FOREIGN KEY (tenant_id, repository_id) REFERENCES inventory.resources (tenant_id, id)
);
CREATE INDEX ON inventory.commits (tenant_id, repository_id, committed_at DESC, id DESC);

CREATE TABLE inventory.pipeline_runs (
  id                 core.id PRIMARY KEY DEFAULT core.new_id('run'),
  tenant_id          core.id NOT NULL,
  pipeline_id        core.id NOT NULL,
  component_id       core.id NOT NULL,                          -- copied at creation so history survives remapping
  instance_id        core.id NOT NULL REFERENCES registry.instances,
  native_id          text,
  native_url         text CHECK (native_url ~ '^https://'),
  operation_id       core.id UNIQUE,                            -- foreign key added after ledger.operations
  origin             text NOT NULL CHECK (origin IN ('PLATFORM', 'PROVIDER')),
  status             text NOT NULL DEFAULT 'QUEUED' CHECK (status IN ('QUEUED', 'RUNNING', 'COMPLETED', 'UNKNOWN')),
  conclusion         text CHECK (conclusion IN ('SUCCEEDED', 'FAILED', 'CANCELLED', 'TIMED_OUT', 'SKIPPED', 'UNKNOWN')),
  native_status      text,
  attempt            integer NOT NULL DEFAULT 1 CHECK (attempt > 0),
  requested_revision core.commit_sha,
  actual_revision    core.commit_sha,
  revision_match     text NOT NULL GENERATED ALWAYS AS (CASE
      WHEN requested_revision IS NULL THEN 'NOT_REQUESTED'
      WHEN actual_revision IS NULL AND status = 'COMPLETED' THEN 'UNVERIFIABLE'
      WHEN actual_revision IS NULL THEN 'PENDING'
      WHEN actual_revision::text = requested_revision::text THEN 'MATCHED'
      ELSE 'MISMATCHED' END) STORED,
  source_revision    text,
  observed_at        timestamptz,
  created_at         timestamptz NOT NULL DEFAULT now(),
  started_at         timestamptz,
  completed_at       timestamptz,
  UNIQUE (tenant_id, id),
  UNIQUE (instance_id, native_id),
  FOREIGN KEY (tenant_id, pipeline_id) REFERENCES inventory.resources (tenant_id, id),
  FOREIGN KEY (tenant_id, component_id) REFERENCES catalog.components (tenant_id, id),
  CHECK ((status = 'COMPLETED') = (conclusion IS NOT NULL)),
  CHECK (origin = 'PLATFORM' OR native_id IS NOT NULL),
  CHECK ((origin = 'PLATFORM') = (operation_id IS NOT NULL))
);
CREATE INDEX ON inventory.pipeline_runs (tenant_id, component_id, created_at DESC, id DESC);
CREATE INDEX ON inventory.pipeline_runs (tenant_id, pipeline_id, created_at DESC, id DESC);
CREATE INDEX ON inventory.pipeline_runs (tenant_id, created_at DESC, id DESC);
CREATE INDEX ON inventory.pipeline_runs (tenant_id, requested_revision);

-- Cached provider confirmations. allowed = false is cached for less time than true.
CREATE TABLE inventory.access_confirmations (
  tenant_id    core.id NOT NULL,
  principal_id core.id NOT NULL REFERENCES core.principals,
  resource_id  core.id NOT NULL,
  allowed      boolean NOT NULL,
  checked_at   timestamptz NOT NULL DEFAULT now(),
  expires_at   timestamptz NOT NULL,
  PRIMARY KEY (principal_id, resource_id),
  FOREIGN KEY (tenant_id, resource_id) REFERENCES inventory.resources (tenant_id, id) ON DELETE CASCADE,
  CHECK (expires_at <= checked_at + CASE WHEN allowed THEN interval '5 minutes' ELSE interval '1 minute' END)
);
CREATE INDEX ON inventory.access_confirmations (expires_at);

CREATE TABLE inventory.discovery_checkpoints (
  instance_id        core.id NOT NULL REFERENCES registry.instances ON DELETE CASCADE,
  native_scope       text NOT NULL,
  kind               text NOT NULL,
  checkpoint         text,
  last_observed_at   timestamptz,
  last_full_sweep_at timestamptz,                               -- only a complete sweep may tombstone
  PRIMARY KEY (instance_id, native_scope, kind)
);
CREATE TABLE inventory.observation_inbox (
  instance_id core.id NOT NULL REFERENCES registry.instances ON DELETE CASCADE,
  event_id    text NOT NULL,
  received_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (instance_id, event_id)
);
CREATE INDEX ON inventory.observation_inbox (received_at);

-- ---------------------------------------------------------------- ledger
CREATE TABLE ledger.operation_transitions (
  from_state text NOT NULL,
  to_state   text NOT NULL,
  PRIMARY KEY (from_state, to_state)
);
INSERT INTO ledger.operation_transitions
SELECT f, unnest(string_to_array(ts, ' ')) FROM (VALUES
  ('PENDING',             'AWAITING_APPROVAL QUEUED REJECTED CANCELLED EXPIRED'),
  ('AWAITING_APPROVAL',   'QUEUED REJECTED CANCELLED EXPIRED PAUSED'),
  ('AWAITING_CREDENTIAL', 'QUEUED CANCELLED EXPIRED'),
  ('PAUSED',              'PENDING CANCELLED EXPIRED'),
  ('QUEUED',              'RUNNING AWAITING_CREDENTIAL PAUSED CANCELLED EXPIRED'),
  ('RUNNING',             'SUCCEEDED FAILED QUEUED AWAITING_CREDENTIAL PAUSED CANCELLED EXPIRED RECONCILING PARTIALLY_SUCCEEDED'),
  ('RECONCILING',         'SUCCEEDED FAILED QUEUED NEEDS_OPERATOR'),
  ('NEEDS_OPERATOR',      'SUCCEEDED FAILED QUEUED')) v(f, ts);

CREATE TABLE ledger.operations (
  id                  core.id PRIMARY KEY DEFAULT core.new_id('op'),
  tenant_id           core.id NOT NULL REFERENCES core.tenants,
  parent_operation_id core.id,
  capability          core.permission_id NOT NULL,
  resource_kind       text NOT NULL,
  resource_id         core.id NOT NULL,
  requested_by        core.id NOT NULL REFERENCES core.principals,
  client_id           text,
  state               text NOT NULL DEFAULT 'PENDING' CHECK (state IN ('PENDING', 'AWAITING_APPROVAL', 'AWAITING_CREDENTIAL', 'PAUSED', 'QUEUED', 'RUNNING', 'RECONCILING',
                        'NEEDS_OPERATOR', 'SUCCEEDED', 'FAILED', 'CANCELLED', 'REJECTED', 'EXPIRED', 'PARTIALLY_SUCCEEDED')),
  terminal            boolean NOT NULL GENERATED ALWAYS AS (state IN ('SUCCEEDED', 'FAILED', 'CANCELLED', 'REJECTED', 'EXPIRED', 'PARTIALLY_SUCCEEDED')) STORED,
  instance_id         core.id NOT NULL REFERENCES registry.instances,
  routing_basis       text NOT NULL CHECK (routing_basis IN ('OWNER', 'PARENT', 'BINDING')),
  binding_id          core.id,
  binding_revision    bigint,
  identity_mode       text NOT NULL CHECK (identity_mode IN ('USER_OAUTH', 'USER_OIDC', 'USER_ENROLLED_TOKEN', 'SERVICE', 'AUTOMATION')),
  grant_id            core.id,
  write_guarantee     text NOT NULL CHECK (write_guarantee IN ('IDEMPOTENT', 'CORRELATION_LOOKUP', 'CONVERGENT', 'NONE')),
  contract_version    text NOT NULL,
  policy_revision     text NOT NULL,
  decision_record     jsonb NOT NULL,                           -- assignments, attributes and guardrails that applied
  inputs              jsonb NOT NULL,
  input_digest        core.sha256 NOT NULL,
  correlation_id      core.id NOT NULL UNIQUE DEFAULT core.new_id('corr'),
  error_code          text,
  error_detail        text,
  flow_id             text,
  authority_at        timestamptz NOT NULL DEFAULT now(),       -- admission or last reconfirmation
  deadline_at         timestamptz,
  created_at          timestamptz NOT NULL DEFAULT now(),
  updated_at          timestamptz NOT NULL DEFAULT now(),
  revision            bigint NOT NULL DEFAULT 1,
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, parent_operation_id) REFERENCES ledger.operations (tenant_id, id),
  FOREIGN KEY (tenant_id, binding_id) REFERENCES registry.bindings (tenant_id, id),
  FOREIGN KEY (tenant_id, grant_id) REFERENCES delegation.grants (tenant_id, id),
  CHECK ((routing_basis = 'BINDING') = (binding_id IS NOT NULL AND binding_revision IS NOT NULL)),
  CHECK ((identity_mode LIKE 'USER\_%') = (grant_id IS NOT NULL))
);
CREATE INDEX ON ledger.operations (tenant_id, requested_by, created_at DESC, id DESC);
CREATE INDEX ON ledger.operations (tenant_id, resource_id);
CREATE INDEX ON ledger.operations (tenant_id, created_at DESC, id DESC) WHERE NOT terminal;
CREATE INDEX ON ledger.operations (grant_id) WHERE NOT terminal;

ALTER TABLE inventory.pipeline_runs ADD FOREIGN KEY (tenant_id, operation_id) REFERENCES ledger.operations (tenant_id, id) DEFERRABLE INITIALLY DEFERRED;

CREATE TABLE ledger.worker_sessions (
  id                core.id PRIMARY KEY DEFAULT core.new_id('sess'),
  workload_subject  text NOT NULL,
  worker_zone       text NOT NULL,
  package_digest    core.sha256 NOT NULL REFERENCES registry.implementations (package_digest),
  instance_ids      core.id[] NOT NULL CHECK (cardinality(instance_ids) > 0),
  last_heartbeat_at timestamptz NOT NULL DEFAULT now(),
  expires_at        timestamptz NOT NULL,
  created_at        timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE ledger.tasks (
  id                  core.id PRIMARY KEY DEFAULT core.new_id('task'),
  tenant_id           core.id REFERENCES core.tenants,          -- NULL only for discovery
  operation_id        core.id,                                  -- NULL for reads and discovery
  retrieval_id        core.id,
  instance_id         core.id NOT NULL REFERENCES registry.instances,
  kind                text NOT NULL CHECK (kind IN ('CREATE_PIPELINE', 'CREATE_PIPELINE_RUN', 'CANCEL_PIPELINE_RUN', 'RESOLVE_REF', 'READ_DETAIL', 'READ_LOG', 'DISCOVER')),
  payload             jsonb NOT NULL,
  phase               text NOT NULL DEFAULT 'EXECUTE' CHECK (phase IN ('EXECUTE', 'RECONCILE')),
  state               text NOT NULL DEFAULT 'READY' CHECK (state IN ('READY', 'LEASED', 'BLOCKED', 'DONE')),
  generation          integer NOT NULL DEFAULT 0,
  lease_id            core.id UNIQUE,
  session_id          core.id REFERENCES ledger.worker_sessions,
  lease_expires_at    timestamptz,
  available_at        timestamptz NOT NULL DEFAULT now(),
  deadline_at         timestamptz NOT NULL,
  created_at          timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, operation_id) REFERENCES ledger.operations (tenant_id, id),
  CHECK ((state = 'LEASED') = (lease_id IS NOT NULL)),
  CHECK ((lease_id IS NULL) = (lease_expires_at IS NULL)),
  CHECK ((kind IN ('CREATE_PIPELINE', 'CREATE_PIPELINE_RUN', 'CANCEL_PIPELINE_RUN')) = (operation_id IS NOT NULL)),
  CHECK (tenant_id IS NOT NULL OR kind = 'DISCOVER')
);
CREATE UNIQUE INDEX one_task_per_operation ON ledger.tasks (operation_id);
CREATE INDEX task_queue ON ledger.tasks (instance_id, available_at, id) WHERE state = 'READY';
CREATE INDEX ON ledger.tasks (lease_expires_at) WHERE state = 'LEASED';

-- One row per lease generation. This is the evidence used after a crash.
CREATE TABLE ledger.task_attempts (
  task_id              core.id NOT NULL REFERENCES ledger.tasks ON DELETE CASCADE,
  generation           integer NOT NULL,
  phase                text NOT NULL,
  session_id           core.id NOT NULL REFERENCES ledger.worker_sessions,
  leased_at            timestamptz NOT NULL DEFAULT now(),
  submission_id        core.id UNIQUE,
  submitted_at         timestamptz,
  call_timeout_seconds integer CHECK (call_timeout_seconds BETWEEN 1 AND 300),
  finished_at          timestamptz,
  outcome              text CHECK (outcome IN ('SUCCEEDED', 'FAILED', 'AMBIGUOUS', 'PROVEN_ABSENT', 'LEASE_EXPIRED')),
  native_id            text,
  error_code           text,
  PRIMARY KEY (task_id, generation),
  CHECK (submitted_at IS NULL OR phase = 'EXECUTE'),
  CHECK (outcome <> 'PROVEN_ABSENT' OR phase = 'RECONCILE')
);

CREATE TABLE ledger.operation_resolutions (
  id           core.id PRIMARY KEY DEFAULT core.new_id('res'),
  tenant_id    core.id NOT NULL,
  operation_id core.id NOT NULL,
  resolution   text NOT NULL CHECK (resolution IN ('CONFIRM_SUCCEEDED', 'CONFIRM_FAILED', 'CONFIRM_ABSENT_AND_REQUEUE')),
  native_id    text,
  evidence     text NOT NULL CHECK (length(btrim(evidence)) > 0),
  resolved_by  core.id NOT NULL REFERENCES core.principals,
  created_at   timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, operation_id) REFERENCES ledger.operations (tenant_id, id),
  CHECK ((resolution = 'CONFIRM_SUCCEEDED') = (native_id IS NOT NULL))
);
CREATE INDEX ON ledger.operation_resolutions (operation_id);
CREATE TRIGGER append_only BEFORE UPDATE OR DELETE ON ledger.operation_resolutions FOR EACH ROW EXECUTE FUNCTION core.reject_change();

CREATE TABLE ledger.cancellations (
  id           core.id PRIMARY KEY DEFAULT core.new_id('cncl'),
  tenant_id    core.id NOT NULL,
  target_kind  text NOT NULL CHECK (target_kind IN ('OPERATION', 'PIPELINE_RUN')),
  target_id    core.id NOT NULL,
  operation_id core.id NOT NULL,                                -- the cancelled operation, or the one that stops the run
  created_by   core.id NOT NULL REFERENCES core.principals,
  created_at   timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, operation_id) REFERENCES ledger.operations (tenant_id, id)
);
CREATE INDEX ON ledger.cancellations (tenant_id, target_id);

-- Ref, detail and log reads. result holds DETAIL data briefly and is cleared on expiry.
CREATE TABLE ledger.retrievals (
  id            core.id PRIMARY KEY,
  tenant_id     core.id NOT NULL REFERENCES core.tenants,
  kind          text NOT NULL CHECK (kind IN ('REF', 'DETAIL', 'LOG')),
  principal_id  core.id NOT NULL REFERENCES core.principals,
  resource_kind text NOT NULL,
  resource_id   core.id NOT NULL,
  request       jsonb NOT NULL DEFAULT '{}',
  status        text NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'RUNNING', 'AVAILABLE', 'FAILED', 'EXPIRED')),
  access_basis  text CHECK (access_basis IN ('PROVIDER_CONFIRMED', 'PLATFORM_ROLE', 'NAMED_EXCEPTION')),
  result        jsonb,
  object_key    text,                                           -- log content lives in the object store
  size_bytes    bigint NOT NULL DEFAULT 0 CHECK (size_bytes >= 0),
  complete      boolean NOT NULL DEFAULT false,
  truncated     boolean NOT NULL DEFAULT false,
  failure_code  text,
  created_at    timestamptz NOT NULL DEFAULT now(),
  expires_at    timestamptz NOT NULL,
  UNIQUE (tenant_id, id),
  CHECK (status = 'AVAILABLE' OR result IS NULL),
  CHECK (status <> 'AVAILABLE' OR kind = 'REF' OR access_basis IS NOT NULL)
);
CREATE INDEX ON ledger.retrievals (expires_at) WHERE status <> 'EXPIRED';
ALTER TABLE ledger.tasks ADD FOREIGN KEY (tenant_id, retrieval_id) REFERENCES ledger.retrievals (tenant_id, id);

CREATE TABLE ledger.idempotency_records (
  tenant_id       core.id NOT NULL REFERENCES core.tenants,
  principal_id    core.id NOT NULL REFERENCES core.principals,
  api_operation   text NOT NULL,                                -- OpenAPI operationId
  idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 16 AND 128),
  fingerprint     core.sha256 NOT NULL,
  resource_kind   text NOT NULL,
  resource_id     core.id NOT NULL,
  operation_id    core.id,
  response_status smallint NOT NULL,
  response_body   jsonb NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  expires_at      timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, principal_id, api_operation, idempotency_key),
  FOREIGN KEY (tenant_id, operation_id) REFERENCES ledger.operations (tenant_id, id)
);
CREATE INDEX ON ledger.idempotency_records (expires_at);

-- ---- operation guard
-- True when the provider may have acted and nothing yet proves the outcome.
CREATE FUNCTION ledger.has_unresolved_submission(p_operation text) RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT EXISTS (
    SELECT 1 FROM ledger.tasks t JOIN ledger.task_attempts a ON a.task_id = t.id
    WHERE t.operation_id = p_operation AND a.submitted_at IS NOT NULL
      AND (a.outcome IS NULL OR a.outcome IN ('AMBIGUOUS', 'LEASE_EXPIRED'))
      AND NOT EXISTS (SELECT 1 FROM ledger.task_attempts r WHERE r.task_id = a.task_id AND r.generation > a.generation AND r.outcome IN ('PROVEN_ABSENT', 'SUCCEEDED', 'FAILED'))
      AND NOT EXISTS (SELECT 1 FROM ledger.operation_resolutions o WHERE o.operation_id = p_operation AND o.created_at >= a.submitted_at))
$$;

CREATE FUNCTION ledger.guard_operation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF (NEW.tenant_id, NEW.capability, NEW.resource_id, NEW.instance_id, NEW.identity_mode, NEW.grant_id, NEW.input_digest, NEW.inputs, NEW.requested_by, NEW.correlation_id)
     IS DISTINCT FROM
     (OLD.tenant_id, OLD.capability, OLD.resource_id, OLD.instance_id, OLD.identity_mode, OLD.grant_id, OLD.input_digest, OLD.inputs, OLD.requested_by, OLD.correlation_id) THEN
    RAISE EXCEPTION 'the routing, identity and inputs of an operation are immutable' USING ERRCODE = 'restrict_violation';
  END IF;
  IF NEW.state <> OLD.state THEN
    IF NOT EXISTS (SELECT 1 FROM ledger.operation_transitions WHERE from_state = OLD.state AND to_state = NEW.state) THEN
      RAISE EXCEPTION 'illegal operation transition % to %', OLD.state, NEW.state USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.state IN ('QUEUED', 'PAUSED', 'AWAITING_CREDENTIAL', 'CANCELLED', 'EXPIRED') AND OLD.state IN ('RUNNING', 'RECONCILING', 'NEEDS_OPERATOR')
       AND ledger.has_unresolved_submission(OLD.id) THEN
      RAISE EXCEPTION 'the provider may have acted; reconcile operation % first', OLD.id USING ERRCODE = 'check_violation';
    END IF;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER a_guard BEFORE UPDATE ON ledger.operations FOR EACH ROW EXECUTE FUNCTION ledger.guard_operation();

-- Keep the queue in step with the operation, whichever code path changes it.
CREATE FUNCTION ledger.sync_task() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF NEW.state = OLD.state THEN RETURN NULL; END IF;
  IF NEW.terminal THEN
    UPDATE ledger.tasks SET state = 'DONE', lease_id = NULL, session_id = NULL, lease_expires_at = NULL WHERE operation_id = NEW.id AND state <> 'DONE';
  ELSIF NEW.state IN ('PENDING', 'PAUSED', 'AWAITING_APPROVAL', 'AWAITING_CREDENTIAL', 'NEEDS_OPERATOR') THEN
    UPDATE ledger.tasks SET state = 'BLOCKED', lease_id = NULL, session_id = NULL, lease_expires_at = NULL WHERE operation_id = NEW.id AND state <> 'BLOCKED';
  ELSIF NEW.state = 'QUEUED' THEN
    UPDATE ledger.tasks SET state = 'READY' WHERE operation_id = NEW.id AND state = 'BLOCKED';
  END IF;
  RETURN NULL;
END $$;
CREATE TRIGGER sync_task AFTER UPDATE ON ledger.operations FOR EACH ROW EXECUTE FUNCTION ledger.sync_task();

-- ---- worker protocol
-- POST /task-leases
CREATE FUNCTION ledger.lease_task(p_session text, p_lease_seconds integer DEFAULT 60) RETURNS SETOF ledger.tasks LANGUAGE plpgsql AS $$
DECLARE t ledger.tasks; s ledger.worker_sessions;
BEGIN
  SELECT * INTO s FROM ledger.worker_sessions WHERE id = p_session AND expires_at > now();
  IF NOT FOUND THEN RAISE EXCEPTION 'SESSION_EXPIRED' USING ERRCODE = 'check_violation'; END IF;
  SELECT q.* INTO t FROM ledger.tasks q JOIN registry.instances i ON i.id = q.instance_id
    WHERE q.state = 'READY' AND q.available_at <= now() AND q.instance_id = ANY (s.instance_ids)
      AND i.worker_zone = s.worker_zone AND i.state IN ('DISCOVERING', 'ACTIVE')
      AND (q.deadline_at > now() OR q.phase = 'RECONCILE')
    ORDER BY q.available_at, q.id FOR UPDATE OF q SKIP LOCKED LIMIT 1;
  IF NOT FOUND THEN RETURN; END IF;
  UPDATE ledger.tasks SET state = 'LEASED', generation = generation + 1, lease_id = core.new_id('lease'), session_id = p_session,
         lease_expires_at = now() + make_interval(secs => p_lease_seconds) WHERE id = t.id RETURNING * INTO t;
  INSERT INTO ledger.task_attempts (task_id, generation, phase, session_id) VALUES (t.id, t.generation, t.phase, p_session);
  IF t.operation_id IS NOT NULL AND t.phase = 'EXECUTE' THEN UPDATE ledger.operations SET state = 'RUNNING' WHERE id = t.operation_id; END IF;
  RETURN NEXT t;
END $$;

CREATE FUNCTION ledger.current_task(p_task text, p_lease text, p_generation integer) RETURNS ledger.tasks LANGUAGE plpgsql AS $$
DECLARE t ledger.tasks;
BEGIN
  SELECT * INTO t FROM ledger.tasks WHERE id = p_task FOR UPDATE;
  IF NOT FOUND OR t.lease_id IS DISTINCT FROM p_lease OR t.generation <> p_generation THEN
    RAISE EXCEPTION 'STALE_GENERATION' USING ERRCODE = 'serialization_failure';
  END IF;
  RETURN t;
END $$;

-- PATCH /task-leases/{id}
CREATE FUNCTION ledger.renew_lease(p_task text, p_lease text, p_generation integer, p_seconds integer) RETURNS timestamptz LANGUAGE plpgsql AS $$
DECLARE t ledger.tasks := ledger.current_task(p_task, p_lease, p_generation);
BEGIN
  IF t.lease_expires_at <= now() THEN RAISE EXCEPTION 'STALE_GENERATION' USING ERRCODE = 'serialization_failure'; END IF;
  UPDATE ledger.tasks SET lease_expires_at = now() + make_interval(secs => p_seconds) WHERE id = t.id RETURNING lease_expires_at INTO t.lease_expires_at;
  RETURN t.lease_expires_at;
END $$;

-- POST /tasks/{id}/submissions. The API re-evaluates policy in the same transaction before calling this.
CREATE FUNCTION ledger.record_submission(p_task text, p_lease text, p_generation integer, p_timeout integer) RETURNS text LANGUAGE plpgsql AS $$
DECLARE t ledger.tasks := ledger.current_task(p_task, p_lease, p_generation); a ledger.task_attempts; o ledger.operations;
BEGIN
  SELECT * INTO a FROM ledger.task_attempts WHERE task_id = p_task AND generation = p_generation;
  IF a.submission_id IS NOT NULL THEN RETURN a.submission_id; END IF;          -- repeated request
  IF t.operation_id IS NULL OR t.phase <> 'EXECUTE' THEN RAISE EXCEPTION 'OUTCOME_NOT_ALLOWED' USING ERRCODE = 'check_violation'; END IF;
  IF t.lease_expires_at <= now() + make_interval(secs => p_timeout) THEN RAISE EXCEPTION 'INSUFFICIENT_LEASE_TIME' USING ERRCODE = 'check_violation'; END IF;
  SELECT * INTO o FROM ledger.operations WHERE id = t.operation_id FOR UPDATE;
  IF o.state <> 'RUNNING' OR t.deadline_at <= now()
     OR NOT EXISTS (SELECT 1 FROM core.principals p WHERE p.id = o.requested_by AND p.state = 'ACTIVE')
     OR (o.grant_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM delegation.grants g WHERE g.id = o.grant_id AND g.state = 'ACTIVE')) THEN
    RAISE EXCEPTION 'AUTHORITY_CHANGED' USING ERRCODE = 'check_violation';
  END IF;
  UPDATE ledger.task_attempts SET submission_id = core.new_id('sub'), submitted_at = now(), call_timeout_seconds = p_timeout
    WHERE task_id = p_task AND generation = p_generation RETURNING submission_id INTO a.submission_id;
  RETURN a.submission_id;
END $$;

CREATE FUNCTION ledger.release_task(p_task text, p_phase text, p_state text, p_delay interval DEFAULT '0') RETURNS void LANGUAGE sql AS $$
  UPDATE ledger.tasks SET phase = p_phase, state = p_state, lease_id = NULL, session_id = NULL, lease_expires_at = NULL, available_at = now() + p_delay WHERE id = p_task
$$;

-- POST /tasks/{id}/results. Returns the new operation state, or NULL for a read.
CREATE FUNCTION ledger.complete_task(p_task text, p_lease text, p_generation integer, p_outcome text,
    p_native_id text DEFAULT NULL, p_error text DEFAULT NULL, p_retry_after integer DEFAULT NULL) RETURNS text LANGUAGE plpgsql AS $$
DECLARE t ledger.tasks; a ledger.task_attempts; o ledger.operations; inconclusive integer; next_state text;
BEGIN
  SELECT * INTO a FROM ledger.task_attempts WHERE task_id = p_task AND generation = p_generation FOR UPDATE;
  IF a.outcome IS NOT NULL AND a.outcome <> 'LEASE_EXPIRED' AND (a.outcome, a.native_id, a.error_code) IS NOT DISTINCT FROM (p_outcome, p_native_id, p_error) THEN
    RETURN (SELECT x.state FROM ledger.operations x JOIN ledger.tasks y ON y.operation_id = x.id WHERE y.id = p_task);   -- repeated result
  END IF;
  t := ledger.current_task(p_task, p_lease, p_generation);
  IF p_outcome = 'FAILED' AND p_error IS NULL THEN RAISE EXCEPTION 'an error code is required' USING ERRCODE = 'check_violation'; END IF;
  IF t.operation_id IS NOT NULL AND t.phase = 'EXECUTE' AND p_outcome <> 'FAILED' AND a.submitted_at IS NULL THEN
    RAISE EXCEPTION 'SUBMISSION_MISSING' USING ERRCODE = 'check_violation';
  END IF;
  UPDATE ledger.task_attempts SET outcome = p_outcome, native_id = p_native_id, error_code = p_error, finished_at = now()
    WHERE task_id = p_task AND generation = p_generation;
  IF t.operation_id IS NULL THEN PERFORM ledger.release_task(p_task, t.phase, 'DONE'); RETURN NULL; END IF;

  SELECT * INTO o FROM ledger.operations WHERE id = t.operation_id FOR UPDATE;
  CASE
    WHEN p_outcome = 'SUCCEEDED' THEN
      IF p_native_id IS NULL AND t.kind <> 'CANCEL_PIPELINE_RUN' THEN RAISE EXCEPTION 'a native ID is required' USING ERRCODE = 'check_violation'; END IF;
      next_state := 'SUCCEEDED'; PERFORM ledger.release_task(p_task, t.phase, 'DONE');
      IF o.resource_kind = 'PIPELINE_RUN' AND t.kind = 'CREATE_PIPELINE_RUN' THEN UPDATE inventory.pipeline_runs SET native_id = p_native_id WHERE id = o.resource_id;
      ELSIF t.kind = 'CREATE_PIPELINE' THEN UPDATE inventory.resources SET native_id = p_native_id WHERE id = o.resource_id; END IF;
    WHEN p_outcome = 'PROVEN_ABSENT' THEN
      next_state := 'QUEUED'; PERFORM ledger.release_task(p_task, 'EXECUTE', 'READY');
    WHEN p_outcome = 'AMBIGUOUS' THEN
      SELECT count(*) INTO inconclusive FROM ledger.task_attempts WHERE task_id = p_task AND phase = 'RECONCILE' AND outcome = 'AMBIGUOUS';
      IF o.write_guarantee = 'NONE' OR inconclusive >= 5 THEN next_state := 'NEEDS_OPERATOR'; PERFORM ledger.release_task(p_task, 'RECONCILE', 'BLOCKED');
      ELSE next_state := 'RECONCILING'; PERFORM ledger.release_task(p_task, 'RECONCILE', 'READY', make_interval(secs => 30 * (inconclusive + 1))); END IF;
    WHEN p_error = 'CREDENTIAL_REJECTED' AND t.phase = 'EXECUTE' THEN
      next_state := 'AWAITING_CREDENTIAL'; PERFORM ledger.release_task(p_task, 'EXECUTE', 'BLOCKED');
    WHEN p_retry_after IS NOT NULL AND t.phase = 'EXECUTE' THEN                 -- a definite refusal, such as throttling
      next_state := 'QUEUED'; PERFORM ledger.release_task(p_task, 'EXECUTE', 'READY', make_interval(secs => p_retry_after));
    ELSE
      next_state := 'FAILED'; PERFORM ledger.release_task(p_task, t.phase, 'DONE');
  END CASE;
  -- An ambiguous write always passes through RECONCILING.
  IF next_state = 'NEEDS_OPERATOR' AND o.state = 'RUNNING' THEN UPDATE ledger.operations SET state = 'RECONCILING' WHERE id = o.id; END IF;
  UPDATE ledger.operations SET state = next_state, error_code = CASE WHEN next_state IN ('FAILED', 'AWAITING_CREDENTIAL') THEN p_error END WHERE id = o.id AND state <> next_state;
  RETURN next_state;
END $$;

-- Run every few seconds. A lease that expires after submission is reconciled, never repeated.
CREATE FUNCTION ledger.expire_leases(p_limit integer DEFAULT 100) RETURNS integer LANGUAGE plpgsql AS $$
DECLARE t ledger.tasks; a ledger.task_attempts; n integer := 0; g text;
BEGIN
  FOR t IN SELECT * FROM ledger.tasks WHERE state = 'LEASED' AND lease_expires_at <= now() ORDER BY lease_expires_at LIMIT p_limit FOR UPDATE SKIP LOCKED LOOP
    UPDATE ledger.task_attempts SET outcome = 'LEASE_EXPIRED', finished_at = now() WHERE task_id = t.id AND generation = t.generation RETURNING * INTO a;
    n := n + 1;
    IF t.operation_id IS NULL OR t.phase = 'RECONCILE' THEN PERFORM ledger.release_task(t.id, t.phase, 'READY');
    ELSIF a.submitted_at IS NULL THEN
      PERFORM ledger.release_task(t.id, 'EXECUTE', 'READY');
      UPDATE ledger.operations SET state = 'QUEUED' WHERE id = t.operation_id AND state = 'RUNNING';
    ELSE
      UPDATE ledger.operations SET state = 'RECONCILING' WHERE id = t.operation_id RETURNING write_guarantee INTO g;
      IF g = 'NONE' THEN
        UPDATE ledger.operations SET state = 'NEEDS_OPERATOR' WHERE id = t.operation_id; PERFORM ledger.release_task(t.id, 'RECONCILE', 'BLOCKED');
      ELSE   -- wait out a paused worker that may still send its call
        PERFORM ledger.release_task(t.id, 'RECONCILE', 'READY', make_interval(secs => a.call_timeout_seconds + 30));
      END IF;
    END IF;
  END LOOP;
  RETURN n;
END $$;

-- POST /operations/{id}/resolutions
CREATE FUNCTION ledger.resolve_operation(p_operation text, p_resolution text, p_evidence text, p_by text, p_native_id text DEFAULT NULL) RETURNS text LANGUAGE plpgsql AS $$
DECLARE o ledger.operations; t ledger.tasks; next_state text;
BEGIN
  SELECT * INTO t FROM ledger.tasks WHERE operation_id = p_operation FOR UPDATE;
  SELECT * INTO o FROM ledger.operations WHERE id = p_operation FOR UPDATE;
  IF o.state IS DISTINCT FROM 'NEEDS_OPERATOR' THEN RAISE EXCEPTION 'OPERATION_NOT_WAITING' USING ERRCODE = 'check_violation'; END IF;
  INSERT INTO ledger.operation_resolutions (tenant_id, operation_id, resolution, native_id, evidence, resolved_by) VALUES (o.tenant_id, o.id, p_resolution, p_native_id, p_evidence, p_by);
  next_state := CASE p_resolution WHEN 'CONFIRM_SUCCEEDED' THEN 'SUCCEEDED' WHEN 'CONFIRM_FAILED' THEN 'FAILED' ELSE 'QUEUED' END;
  PERFORM ledger.release_task(t.id, CASE next_state WHEN 'QUEUED' THEN 'EXECUTE' ELSE t.phase END, CASE next_state WHEN 'QUEUED' THEN 'READY' ELSE 'DONE' END);
  IF next_state = 'SUCCEEDED' AND t.kind = 'CREATE_PIPELINE_RUN' THEN UPDATE inventory.pipeline_runs SET native_id = p_native_id WHERE id = o.resource_id;
  ELSIF next_state = 'SUCCEEDED' AND t.kind = 'CREATE_PIPELINE' THEN UPDATE inventory.resources SET native_id = p_native_id WHERE id = o.resource_id; END IF;
  UPDATE ledger.operations SET state = next_state, error_code = CASE next_state WHEN 'FAILED' THEN 'OPERATOR_CONFIRMED_FAILURE' END WHERE id = o.id;
  RETURN next_state;
END $$;

-- ---------------------------------------------------------------- events
-- A transaction appends events with its state change. The publisher then stamps positions.
-- Readers use position only, so a slow transaction cannot be skipped by a cursor.
CREATE TABLE events.subject_sequences (
  resource_kind text NOT NULL,
  resource_id   core.id NOT NULL,
  last_sequence bigint NOT NULL,
  PRIMARY KEY (resource_kind, resource_id)
);
CREATE TABLE events.feed (
  id                 core.id PRIMARY KEY DEFAULT core.new_id('evt'),
  ordinal            bigint GENERATED ALWAYS AS IDENTITY,
  position           bigint UNIQUE,                             -- NULL until published
  tenant_id          core.id NOT NULL REFERENCES core.tenants,
  type               text NOT NULL,
  resource_kind      text NOT NULL,
  resource_id        core.id NOT NULL,
  sequence           bigint NOT NULL,
  component_id       core.id,
  owner_principal_id core.id REFERENCES core.principals,        -- set for personal resources
  admin_only         boolean NOT NULL DEFAULT false,
  flow_id            text,
  occurred_at        timestamptz NOT NULL DEFAULT now(),
  UNIQUE (resource_kind, resource_id, sequence)
);
CREATE INDEX unpublished ON events.feed (ordinal) WHERE position IS NULL;
CREATE INDEX ON events.feed (tenant_id, position);
CREATE INDEX ON events.feed (occurred_at);
CREATE TABLE events.publisher (
  only_row      boolean PRIMARY KEY DEFAULT true CHECK (only_row),
  last_position bigint NOT NULL DEFAULT 0
);
INSERT INTO events.publisher DEFAULT VALUES;

CREATE FUNCTION events.append(p_tenant text, p_type text, p_kind text, p_resource text, p_component text DEFAULT NULL,
    p_owner text DEFAULT NULL, p_admin boolean DEFAULT false, p_flow text DEFAULT NULL) RETURNS bigint
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE s bigint;
BEGIN
  -- An API role can write events only for its own tenant.
  IF core.current_tenant() IS NOT NULL AND core.current_tenant() <> p_tenant THEN RAISE EXCEPTION 'wrong tenant' USING ERRCODE = 'insufficient_privilege'; END IF;
  INSERT INTO events.subject_sequences VALUES (p_kind, p_resource, 1)
    ON CONFLICT (resource_kind, resource_id) DO UPDATE SET last_sequence = events.subject_sequences.last_sequence + 1 RETURNING last_sequence INTO s;
  INSERT INTO events.feed (tenant_id, type, resource_kind, resource_id, sequence, component_id, owner_principal_id, admin_only, flow_id)
    VALUES (p_tenant, p_type, p_kind, p_resource, s, p_component, p_owner, p_admin, p_flow);
  RETURN s;
END $$;

CREATE FUNCTION events.publish(p_limit integer DEFAULT 1000) RETURNS integer LANGUAGE plpgsql AS $$
DECLARE base bigint; n integer;
BEGIN
  SELECT last_position INTO base FROM events.publisher FOR UPDATE;             -- one publisher at a time
  WITH batch AS (SELECT id, row_number() OVER (ORDER BY ordinal) AS rn FROM (SELECT id, ordinal FROM events.feed WHERE position IS NULL ORDER BY ordinal LIMIT p_limit) q)
  UPDATE events.feed f SET position = base + b.rn FROM batch b WHERE f.id = b.id;
  GET DIAGNOSTICS n = ROW_COUNT;
  UPDATE events.publisher SET last_position = base + n;
  RETURN n;
END $$;

-- Operation and run changes always produce an event, whichever code path makes them.
CREATE FUNCTION events.on_operation() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF TG_OP = 'INSERT' OR NEW.state <> OLD.state THEN
    PERFORM events.append(NEW.tenant_id, 'platform-api.operation.' || CASE TG_OP WHEN 'INSERT' THEN 'created' ELSE 'changed' END, 'OPERATION', NEW.id, NULL, NULL, false, NEW.flow_id);
  END IF;
  RETURN NULL;
END $$;
CREATE TRIGGER emit AFTER INSERT OR UPDATE ON ledger.operations FOR EACH ROW EXECUTE FUNCTION events.on_operation();
CREATE FUNCTION events.on_run() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF TG_OP = 'INSERT' OR (NEW.status, NEW.conclusion, NEW.revision_match, NEW.native_id) IS DISTINCT FROM (OLD.status, OLD.conclusion, OLD.revision_match, OLD.native_id) THEN
    PERFORM events.append(NEW.tenant_id, 'platform-api.pipeline-run.' || CASE TG_OP WHEN 'INSERT' THEN 'created' ELSE 'changed' END, 'PIPELINE_RUN', NEW.id, NEW.component_id);
  END IF;
  RETURN NULL;
END $$;
CREATE TRIGGER emit AFTER INSERT OR UPDATE ON inventory.pipeline_runs FOR EACH ROW EXECUTE FUNCTION events.on_run();

-- ---------------------------------------------------------------- audit
CREATE TABLE audit.records (
  id                 core.id NOT NULL DEFAULT core.new_id('aud'),
  occurred_at        timestamptz NOT NULL DEFAULT now(),
  tenant_id          core.id,                                   -- NULL for installation actions
  actor_principal_id core.id NOT NULL,
  client_id          text,
  action             text NOT NULL,
  subject_kind       text NOT NULL,
  subject_id         core.id NOT NULL,
  result             text NOT NULL CHECK (result IN ('ALLOWED', 'DENIED')),
  policy_revision    text NOT NULL,
  request_id         text NOT NULL,
  details            jsonb NOT NULL DEFAULT '{}',               -- redacted by the API before it is written
  PRIMARY KEY (occurred_at, id)
) PARTITION BY RANGE (occurred_at);
CREATE TABLE audit.records_default PARTITION OF audit.records DEFAULT;
CREATE INDEX ON audit.records (tenant_id, occurred_at DESC, id DESC);
CREATE INDEX ON audit.records (tenant_id, actor_principal_id, occurred_at DESC);
CREATE INDEX ON audit.records (tenant_id, subject_id, occurred_at DESC);
CREATE TRIGGER append_only BEFORE UPDATE OR DELETE ON audit.records FOR EACH ROW EXECUTE FUNCTION core.reject_change();

-- Call monthly, ahead of time. Retention drops whole partitions, which the append-only trigger permits.
CREATE FUNCTION audit.add_month(p_month date) RETURNS void LANGUAGE plpgsql AS $$
DECLARE a date := date_trunc('month', p_month)::date;
BEGIN
  EXECUTE format('CREATE TABLE IF NOT EXISTS audit.%I PARTITION OF audit.records FOR VALUES FROM (%L) TO (%L)',
                 'records_' || to_char(a, 'YYYYMM'), a::text || ' 00:00:00+00', (a + interval '1 month')::date::text || ' 00:00:00+00');
END $$;
SELECT audit.add_month((now() + make_interval(months => m))::date) FROM generate_series(0, 3) m;

-- ---------------------------------------------------------------- maintenance
-- Expired idempotency records are kept until their operation ends.
CREATE FUNCTION ledger.purge() RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  DELETE FROM ledger.idempotency_records r WHERE r.expires_at <= now()
    AND NOT EXISTS (SELECT 1 FROM ledger.operations o WHERE o.id = r.operation_id AND NOT o.terminal);
  UPDATE ledger.retrievals SET status = 'EXPIRED', result = NULL, object_key = NULL WHERE expires_at <= now() AND status <> 'EXPIRED';
  DELETE FROM inventory.access_confirmations WHERE expires_at <= now();
  DELETE FROM inventory.observation_inbox WHERE received_at <= now() - interval '7 days';
  DELETE FROM registry.routing_evaluations WHERE expires_at <= now();
  UPDATE delegation.enrollment_sessions SET status = 'EXPIRED' WHERE status = 'PENDING' AND expires_at <= now();
  UPDATE access.role_assignments SET state = 'EXPIRED' WHERE state <> 'EXPIRED' AND expires_at <= now();
END $$;

-- ---------------------------------------------------------------- revision triggers
DO $$
DECLARE r record;
BEGIN
  FOR r IN SELECT c.table_schema s, c.table_name t FROM information_schema.columns c
           WHERE c.column_name = 'revision' AND c.table_schema IN ('registry', 'catalog', 'access', 'delegation', 'inventory', 'ledger') LOOP
    EXECUTE format('CREATE TRIGGER touch BEFORE UPDATE ON %I.%I FOR EACH ROW EXECUTE FUNCTION core.touch()', r.s, r.t);
  END LOOP;
END $$;

-- ---------------------------------------------------------------- grants
GRANT USAGE ON SCHEMA core, registry, catalog, access, delegation, inventory, ledger, events, audit TO platform_system;
GRANT ALL ON ALL TABLES IN SCHEMA core, registry, catalog, access, delegation, inventory, ledger, events TO platform_system;
GRANT SELECT, INSERT ON audit.records TO platform_system;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA events TO platform_system;

GRANT USAGE ON SCHEMA core, registry, catalog, access, delegation, inventory, ledger, events, audit TO platform_api;
GRANT SELECT ON core.tenants, core.principals, core.tenant_members TO platform_api;
GRANT SELECT (id, implementation_id, implementation_version, display_name, base_url, worker_zone, owner_tenant_id, labels, state, health, health_at) ON registry.instances TO platform_api;
GRANT SELECT ON registry.instance_methods, registry.instance_capabilities, registry.detail_check_overrides, registry.scope_claims TO platform_api;
GRANT UPDATE (detail_check_override_allowed) ON registry.scope_claims TO platform_api;
GRANT SELECT, INSERT, UPDATE, DELETE ON registry.bindings, registry.placement_constraints, registry.routing_evaluations TO platform_api;
GRANT SELECT, INSERT, UPDATE, DELETE ON catalog.sources TO platform_api;
GRANT SELECT ON ALL TABLES IN SCHEMA catalog, inventory, access TO platform_api;
GRANT INSERT ON catalog.snapshots, catalog.protected_changes, catalog.protected_change_decisions TO platform_api;
GRANT UPDATE (status) ON catalog.protected_changes TO platform_api;
GRANT UPDATE (classification, classified_by) ON catalog.environments TO platform_api;
GRANT INSERT, UPDATE, DELETE ON access.roles, access.role_permissions, access.role_assignments, access.guardrails, access.application_administrators TO platform_api;
GRANT UPDATE (permissions) ON access.delegation_ceilings TO platform_api;
GRANT SELECT, INSERT ON delegation.enrollment_sessions TO platform_api;
GRANT SELECT ON delegation.grants TO platform_api;
GRANT UPDATE (state, is_default) ON delegation.grants TO platform_api;
GRANT INSERT ON inventory.resources, inventory.pipelines, inventory.pipeline_runs TO platform_api;
GRANT INSERT, UPDATE, DELETE ON inventory.resource_mappings, inventory.resource_restrictions, inventory.restriction_exceptions TO platform_api;
GRANT UPDATE (mapping_status) ON inventory.resources TO platform_api;
GRANT SELECT, INSERT ON ledger.operations, ledger.tasks, ledger.retrievals, ledger.idempotency_records, ledger.cancellations TO platform_api;
GRANT SELECT ON ledger.operation_resolutions TO platform_api;
GRANT UPDATE (state) ON ledger.operations TO platform_api;
GRANT SELECT ON ledger.task_attempts, ledger.operation_transitions TO platform_api;
GRANT SELECT ON events.feed TO platform_api;
GRANT SELECT, INSERT ON audit.records TO platform_api;

GRANT USAGE ON SCHEMA core, registry, access, audit TO platform_operator;
GRANT SELECT, INSERT, UPDATE ON core.tenants TO platform_operator;
GRANT SELECT ON core.principals, access.permissions TO platform_operator;
GRANT SELECT, INSERT, UPDATE ON registry.implementations, registry.instances TO platform_operator;
GRANT SELECT, INSERT, UPDATE, DELETE ON registry.instance_methods, registry.instance_capabilities, registry.scope_claims, registry.detail_check_overrides, registry.placement_constraints, access.guardrails TO platform_operator;
GRANT SELECT, INSERT ON audit.records TO platform_operator;

GRANT USAGE ON SCHEMA core, catalog TO platform_catalog_importer;
GRANT SELECT ON core.principals, catalog.sources, catalog.environments TO platform_catalog_importer;
GRANT SELECT, INSERT, UPDATE ON catalog.applications, catalog.components, catalog.teams, catalog.snapshots, catalog.protected_changes TO platform_catalog_importer;
GRANT SELECT, INSERT, UPDATE, DELETE ON catalog.team_members TO platform_catalog_importer;
GRANT INSERT (id, tenant_id, external_key, display_name, region), UPDATE (display_name) ON catalog.environments TO platform_catalog_importer;  -- not classification or region

-- ---------------------------------------------------------------- row-level security
DO $$
DECLARE r record; own text := 'tenant_id = core.current_tenant()';
BEGIN
  -- Default: every table with tenant_id is limited to the current tenant.
  FOR r IN SELECT c.table_schema s, c.table_name t FROM information_schema.columns c JOIN information_schema.tables b USING (table_schema, table_name)
           WHERE c.column_name = 'tenant_id' AND b.table_type = 'BASE TABLE' AND c.table_name !~ '^records_'
             AND c.table_schema IN ('core', 'registry', 'catalog', 'access', 'delegation', 'inventory', 'ledger', 'events', 'audit') LOOP
    EXECUTE format('ALTER TABLE %I.%I ENABLE ROW LEVEL SECURITY', r.s, r.t);
    EXECUTE format('CREATE POLICY system_all ON %I.%I TO platform_system USING (true) WITH CHECK (true)', r.s, r.t);
    EXECUTE format('CREATE POLICY tenant_only ON %I.%I TO platform_api, platform_catalog_importer USING (%s) WITH CHECK (%s)', r.s, r.t, own, own);
  END LOOP;
END $$;

-- Rows with no tenant that tenants may read but never write.
CREATE POLICY read_installation ON access.roles FOR SELECT TO platform_api USING (tenant_id IS NULL);
CREATE POLICY read_installation ON access.guardrails FOR SELECT TO platform_api USING (tenant_id IS NULL);
CREATE POLICY read_installation ON registry.placement_constraints FOR SELECT TO platform_api USING (tenant_id IS NULL);
-- Operators see and write installation rows only, plus every scope claim.
CREATE POLICY operator_rows ON access.guardrails TO platform_operator USING (tenant_id IS NULL) WITH CHECK (tenant_id IS NULL);
CREATE POLICY operator_rows ON registry.placement_constraints TO platform_operator USING (tenant_id IS NULL) WITH CHECK (tenant_id IS NULL);
CREATE POLICY operator_rows ON registry.scope_claims TO platform_operator USING (true) WITH CHECK (true);
CREATE POLICY operator_rows ON audit.records TO platform_operator USING (tenant_id IS NULL) WITH CHECK (tenant_id IS NULL);
-- Personal rows need the right person as well as the right tenant.
CREATE POLICY owner_only ON delegation.grants AS RESTRICTIVE TO platform_api USING (principal_id = core.current_principal());
CREATE POLICY owner_only ON delegation.enrollment_sessions AS RESTRICTIVE TO platform_api USING (principal_id = core.current_principal());
CREATE POLICY owner_only ON ledger.retrievals AS RESTRICTIVE TO platform_api USING (principal_id = core.current_principal());
CREATE POLICY owner_only ON ledger.idempotency_records AS RESTRICTIVE TO platform_api USING (principal_id = core.current_principal());
CREATE POLICY owner_only ON events.feed AS RESTRICTIVE FOR SELECT TO platform_api USING (owner_principal_id IS NULL OR owner_principal_id = core.current_principal());

-- API requests can hold, release or cancel work. Only the worker protocol and the resolution function record outcomes.
CREATE POLICY no_outcomes ON ledger.operations AS RESTRICTIVE FOR UPDATE TO platform_api
  USING (true) WITH CHECK (state IN ('PENDING', 'AWAITING_APPROVAL', 'QUEUED', 'PAUSED', 'CANCELLED', 'REJECTED'));

-- Tables without tenant_id that need a policy of their own.
ALTER TABLE registry.instances ENABLE ROW LEVEL SECURITY;
CREATE POLICY system_all ON registry.instances TO platform_system, platform_operator USING (true) WITH CHECK (true);
CREATE POLICY available_instances ON registry.instances FOR SELECT TO platform_api USING (
  owner_tenant_id = core.current_tenant() OR EXISTS (SELECT 1 FROM registry.scope_claims c WHERE c.instance_id = instances.id AND c.tenant_id = core.current_tenant()));
ALTER TABLE access.role_permissions ENABLE ROW LEVEL SECURITY;
CREATE POLICY system_all ON access.role_permissions TO platform_system USING (true) WITH CHECK (true);
CREATE POLICY read_visible ON access.role_permissions FOR SELECT TO platform_api USING (EXISTS (SELECT 1 FROM access.roles r WHERE r.id = role_id));
CREATE POLICY write_own ON access.role_permissions TO platform_api USING (EXISTS (SELECT 1 FROM access.roles r WHERE r.id = role_id AND r.tenant_id = core.current_tenant()));
ALTER TABLE ledger.task_attempts ENABLE ROW LEVEL SECURITY;
CREATE POLICY system_all ON ledger.task_attempts TO platform_system USING (true) WITH CHECK (true);
CREATE POLICY read_visible ON ledger.task_attempts FOR SELECT TO platform_api USING (EXISTS (SELECT 1 FROM ledger.tasks t WHERE t.id = task_id));
ALTER TABLE inventory.pipelines ENABLE ROW LEVEL SECURITY;
CREATE POLICY system_all ON inventory.pipelines TO platform_system USING (true) WITH CHECK (true);
CREATE POLICY through_resource ON inventory.pipelines TO platform_api USING (EXISTS (SELECT 1 FROM inventory.resources r WHERE r.id = resource_id));
ALTER TABLE core.principals ENABLE ROW LEVEL SECURITY;
CREATE POLICY system_all ON core.principals TO platform_system, platform_operator, platform_catalog_importer USING (true) WITH CHECK (true);
CREATE POLICY tenant_members ON core.principals FOR SELECT TO platform_api USING (EXISTS (SELECT 1 FROM core.tenant_members m WHERE m.principal_id = principals.id AND m.tenant_id = core.current_tenant()));
ALTER TABLE core.tenants ENABLE ROW LEVEL SECURITY;
CREATE POLICY system_all ON core.tenants TO platform_system, platform_operator USING (true) WITH CHECK (true);
CREATE POLICY own_tenant ON core.tenants FOR SELECT TO platform_api USING (id = core.current_tenant());

-- Worker and maintenance functions are not callable by API roles.
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA ledger, events, audit FROM PUBLIC;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA ledger, events TO platform_system;
GRANT EXECUTE ON FUNCTION events.append(text, text, text, text, text, text, boolean, text) TO platform_api, platform_catalog_importer;
GRANT EXECUTE ON FUNCTION ledger.has_unresolved_submission(text) TO platform_api;
GRANT USAGE ON SCHEMA events TO platform_catalog_importer;

COMMENT ON SCHEMA inventory IS 'BASIC tier only. Branch names, commit messages, inputs and people must never be added here.';
COMMENT ON SCHEMA delegation IS 'References to vaulted credentials. Provider tokens are never stored in this database.';
COMMENT ON COLUMN ledger.retrievals.result IS 'DETAIL tier. Readable only by the creator and cleared when the retrieval expires.';
COMMENT ON COLUMN ledger.operations.inputs IS 'DETAIL tier. The API must not return it with BASIC access.';

-- +goose StatementEnd
