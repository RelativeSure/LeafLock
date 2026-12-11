// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

// https://astro.build/config
export default defineConfig({
	site: 'https://leaflock.app',
	integrations: [
		starlight({
			title: 'LeafLock',
			social: [{ icon: 'github', label: 'GitHub', href: 'https://github.com/RelativeSure/LeafLock' }],
			sidebar: [
				{ label: 'Overview', items: [{ label: 'LeafLock Docs', link: '/' }] },
				{ label: 'Getting Started', items: [{ autogenerate: { directory: 'getting-started' } }] },
				{ label: 'Architecture', items: [{ autogenerate: { directory: 'architecture' } }] },
				{ label: 'Features', items: [{ autogenerate: { directory: 'features' } }] },
				{ label: 'Deployment', items: [{ autogenerate: { directory: 'deployment' } }] },
				{ label: 'Operations', items: [{ autogenerate: { directory: 'operations' } }] },
				{ label: 'API', items: [{ autogenerate: { directory: 'api' } }] },
				{ label: 'Troubleshooting', items: [{ autogenerate: { directory: 'troubleshooting' } }] },
				{ label: 'Legal', items: [{ autogenerate: { directory: 'legal' } }] },
				{ label: 'Swagger', items: [{ autogenerate: { directory: 'swagger' } }] },
			],
		}),
	],
});
