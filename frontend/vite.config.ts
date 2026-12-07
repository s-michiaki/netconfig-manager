/// <reference types="node" />
import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";

// 開発サーバーは /api を backend に中継する（ブラウザからは同一オリジンに見える）
// Docker では API_PROXY_TARGET=http://backend:8000 を指定する
export default defineConfig({
  plugins: [react()],
  build: {
    // フォントは data: URL に埋め込まず、常にファイルとして出力する（CSP の font-src を 'self' だけにするため）
    assetsInlineLimit: (file) => (/\.(woff2?|ttf|otf)$/.test(file) ? false : undefined),
    rolldownOptions: {
      output: {
        // 全画面で使うライブラリはまとめて1つにし、画面のファイルを小さく保つ（ブラウザのキャッシュも効きやすい）
        // （Vite 8 の rolldown は manualChunks のオブジェクト形式を使えないため、codeSplitting で同じ分け方にしている）
        codeSplitting: {
          groups: [
            { name: "vendor", test: /[\\/]node_modules[\\/](react|react-dom|react-router|react-router-dom|scheduler|axios)[\\/]/ },
          ],
        },
      },
    },
  },
  // 単体テスト（Vitest。npm run test）。画面の操作の確認は Playwright の e2e/ 側で行うので、e2e/ は拾わない
  test: {
    include: ["src/**/*.test.{ts,tsx}"],
    exclude: ["node_modules/**", "dist/**", "e2e/**"],
    environment: "jsdom",
    setupFiles: ["src/test-setup.ts"],
    restoreMocks: true,
    env: { TZ: "Asia/Tokyo" }, // 日時の整形のテストが、実行する場所のタイムゾーンに左右されないように
  },
  server: {
    host: "0.0.0.0",
    port: 3000,
    proxy: {
      "/api": {
        target: process.env.API_PROXY_TARGET || "http://localhost:8000",
        changeOrigin: true,
        ws: true,
      },
    },
  },
});
