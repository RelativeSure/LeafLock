# LeafLock Documentation

[![Built with Starlight](https://astro.badg.es/v2/built-with-starlight/tiny.svg)](https://starlight.astro.build)

Documentation site for LeafLock - A secure notes application with end-to-end encryption and real-time collaboration.

## 📁 Documentation Structure

```plaintext
docs/
├── src/content/docs/
│   ├── architecture/       # System architecture
│   ├── features/          # Feature documentation
│   ├── deployment/        # Deployment guides
│   ├── operations/        # Operations & maintenance
│   ├── api/              # API documentation
│   ├── troubleshooting/   # Common issues & solutions
│   └── legal/            # Legal & compliance
├── src/assets/           # Images and assets
├── public/              # Static files
└── astro.config.mjs     # Astro configuration
```

## 🧞 Commands

All commands are run from the root of the project, from a terminal:

| Command                   | Action                                           |
| :------------------------ | :----------------------------------------------- |
| `pnpm install`             | Installs dependencies                            |
| `pnpm dev`             | Starts local dev server at `localhost:4321`      |
| `pnpm build`           | Build your production site to `./dist/`          |
| `pnpm preview`         | Preview your build locally, before deploying     |
| `pnpm astro ...`       | Run CLI commands like `astro add`, `astro check` |
| `pnpm astro -- --help` | Get help using the Astro CLI                     |

## 📖 Key Documentation

### Authentication
- **[Authentication](./src/content/docs/features/authentication.mdx)** - Sessions, MFA, `AUTH_SECRET`, auth endpoints

### Development
- Start the docs server: `pnpm dev`
- Build for production: `pnpm build`
- Preview build: `pnpm preview`

## 🔗 Links

- **LeafLock Repository**: https://github.com/RelativeSure/LeafLock
- **Starlight Documentation**: https://starlight.astro.build/
- **Astro Documentation**: https://docs.astro.build