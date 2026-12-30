# Rural website

This branch holds the inputs that the website container needs to serve its pages,
documentation, examples and discovery files. The [main branch](https://github.com/Eris-Margeta/rural-db-public/tree/main)
contains the database and build instructions.

Build from the repository root.

```sh
docker build -f website/Dockerfile -t rural-website .
```

The build verifies the site manifest and the runtime serves the website on port
8088. The [deployment manifest](website/site/build.json) identifies the files in
this snapshot. Changes to a page require a fresh revision of the sitemap,
structured data and all three reading guides.

The [Apache License 2.0](LICENSE) covers Rural. See [NOTICE](NOTICE), the
[template notice](docs/notices/template-MIT.txt) and the [font licenses](website/site/assets/licenses/).
