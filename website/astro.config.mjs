// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import { sidebar } from './src/sidebar.mjs';

export default defineConfig({
  site: 'https://www.flareover.com',
  base: '/docs',
  outDir: './dist',
  integrations: [
    starlight({
      title: 'flareover',
      description:
        'Move your site off the orange cloud onto your own EU servers, without changing how it behaves. A deterministic, 0% false-positive migration engine.',
      logo: { src: './src/assets/logo-mark.svg', alt: 'flareover' },
      favicon: '/favicon.svg',
      head: [{ tag: 'meta', attrs: { name: 'referrer', content: 'strict-origin-when-cross-origin' } }],
      customCss: ['./src/styles/theme.css'],
      // Wraps Starlight's own footer to add the privacy notice link, so it
      // reaches every docs page instead of only the hand-written landing.
      components: {
        Footer: './src/components/Footer.astro',
      },
      social: [
        { icon: 'github', label: 'GitHub', href: 'https://github.com/fabriziosalmi/flareover' },
      ],
      editLink: {
        baseUrl: 'https://github.com/fabriziosalmi/flareover/edit/main/website/',
      },
      sidebar,
      // Shell blocks render as plain code, not as a mock terminal window with
      // title-bar dots: the same choice the landing makes. The copy button stays.
      expressiveCode: {
        defaultProps: {
          overridesByLang: {
            'bash,sh,shell,zsh,console': { frame: 'none' },
          },
        },
      },
    }),
  ],
});
