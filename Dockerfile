# GoReleaser builds the binaries and puts them in the build context. Run "make
# snapshot" to build the images locally.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
ARG TARGETPLATFORM
ARG BINARY
COPY $TARGETPLATFORM/$BINARY /app
USER 65532:65532
ENTRYPOINT ["/app"]
