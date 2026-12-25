# Autentico documentation

The source of the documentation published at [getautentico.dev](https://getautentico.dev). It is an [Astro](https://astro.build) site that uses the [Starlight](https://starlight.astro.build) theme.

## Run it locally

Use the Node.js version in [`.node-version`](../.node-version) and the pnpm version in the root [`package.json`](../package.json) (`packageManager`). The publishing workflow uses the same two files.

From the repository root:

```bash
cd docs-web
pnpm install
pnpm dev
```

`pnpm dev` prints the local address, by default `http://localhost:4321`, and reloads the page when you save a file.

| Command        | What it does                                                     |
| :------------- | :--------------------------------------------------------------- |
| `pnpm dev`     | Starts the development server                                    |
| `pnpm build`   | Builds the site into `docs-web/dist/`                            |
| `pnpm preview` | Serves the result of `pnpm build`, to check it before publishing |

Run `pnpm build` before you open a pull request. It is the same build that publishes the site.

## Where things are

| Path                | What it holds                                                                                       |
| :------------------ | :-------------------------------------------------------------------------------------------------- |
| `src/content/docs/` | The pages. A file's path is its address: `deployment/docker` is at `/deployment/docker/`            |
| `astro.config.mjs`  | Site settings and the sidebar. The sidebar is written by hand, so add a new page there too          |
| `public/llms.txt`   | The documentation as one plain-text file. It is edited by hand, so update it when a page changes    |

## Publishing

[`.github/workflows/docs.yml`](../.github/workflows/docs.yml) builds the site and deploys it to GitHub Pages when a change under `docs-web/` reaches `main`. It can also be started by hand from the Actions tab.
