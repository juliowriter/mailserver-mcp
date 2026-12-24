# Built by GoReleaser, which puts the binaries in one folder for each platform.
FROM busybox:1.37 AS files
RUN mkdir -p /data && chown 65532:65532 /data && chmod 700 /data

FROM gcr.io/distroless/static-debian12:nonroot
ARG TARGETPLATFORM
COPY --from=files --chown=65532:65532 /data /var/lib/mailserver-mcp
COPY $TARGETPLATFORM/mailserver-mcp /usr/bin/mailserver-mcp
VOLUME /var/lib/mailserver-mcp
EXPOSE 8090
ENTRYPOINT ["/usr/bin/mailserver-mcp"]
CMD ["serve"]
