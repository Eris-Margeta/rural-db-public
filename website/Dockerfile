# Build context: repository root. Only explicit public inputs enter the image.
FROM golang:1.25.12@sha256:dbeddb5e728ea4b5ba7920574413e311025ffa42d196793857e4d160e8dfe60d AS build
WORKDIR /build/website
COPY website/go.mod ./
COPY website/main.go ./
COPY website/internal/ ./internal/
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /rural-website .

FROM scratch
COPY --from=build /rural-website /rural-website
# Public pages: the committed output of website/site-src/build.py (website/site-src itself stays out).
COPY website/site/ /public/website/site/
# BEMBE wiki: the handler reads website/static/bembe/wiki/ under the served root.
COPY website/static/bembe/wiki/ /public/website/static/bembe/wiki/
# Bembe client: the whole web directory (lab pages, underscore stubs and tests are removed by the ignore file;
# runtime/, engine/ and the Zig sources are never inside it).
COPY demos/bembe/web/ /public/demos/bembe/web/
COPY benchmarks/results/2026-09-23/report.html benchmarks/results/2026-09-23/results.json /public/benchmarks/results/2026-09-23/
USER 65532:65532
RUN ["/rural-website", "-repo", "/public", "-verify-site"]
EXPOSE 8088
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["/rural-website", "-healthcheck"]
ENTRYPOINT ["/rural-website"]
CMD ["-repo", "/public", "-addr", "0.0.0.0:8088", "-public", "-canonical-host", "www.rural.internet.technology"]
