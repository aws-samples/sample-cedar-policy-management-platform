import { defineConfig } from 'tsup';

export default defineConfig({
  entry: {
    index: 'src/index.ts',
    'express-middleware': 'src/express-middleware.ts',
    'nextjs-middleware': 'src/nextjs-middleware.ts',
    'can-helper': 'src/can-helper.ts',
  },
  format: ['cjs', 'esm'],
  dts: true,
  clean: true,
  splitting: false,
  sourcemap: true,
  external: ['express', '@aws-sdk/client-verifiedpermissions'],
});
