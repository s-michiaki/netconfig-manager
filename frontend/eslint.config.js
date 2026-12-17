// ESLint の設定（flat config）。実行: npm run lint
//   typescript-eslint の recommended（型情報を使わない側）と、React の hooks の規則を使う
//   方針は docs/development.md の「リンター（ESLint）」を参照
import js from "@eslint/js";
import globals from "globals";
import reactHooks from "eslint-plugin-react-hooks";
import reactRefresh from "eslint-plugin-react-refresh";
import tseslint from "typescript-eslint";

export default tseslint.config(
  // 生成物・依存は対象外（e2e/dist/ などの Playwright・vite の出力も含む）
  { ignores: ["dist/**", "node_modules/**", "coverage/**", "test-results/**", "playwright-report/**", "build-ca/**"] },
  js.configs.recommended,
  tseslint.configs.recommended,
  {
    files: ["src/**/*.{ts,tsx}"],
    languageOptions: { globals: globals.browser },
    plugins: { "react-hooks": reactHooks },
    rules: {
      "react-hooks/rules-of-hooks": "error",
      // 警告は 0 件にする（npm run lint は --max-warnings 0）。直せない所だけ、理由つきの eslint-disable を付ける
      "react-hooks/exhaustive-deps": "warn",
      // `x == null`（null と undefined をまとめて見る書き方）は意図して使っているので許す。それ以外の == は不具合のもと
      eqeqeq: ["error", "always", { null: "ignore" }],
      // 全角空白（U+3000）・NBSP を、画面の文言（文字列・テンプレート・JSX の文字）にわざと使っている。コードの位置にあるものだけ検出する
      "no-irregular-whitespace": ["error", { skipStrings: true, skipTemplates: true, skipJSXText: true, skipComments: true, skipRegExps: true }],
    },
  },
  {
    // ページ・部品のファイルからはコンポーネント以外（関数・フック・定数）を export しない（Fast Refresh のため。型の export は対象外）。
    // auth.tsx・idle.tsx・topology/ は Context・フックを持つ別の作りなので対象にしない
    files: ["src/pages/**/*.tsx", "src/components/**/*.tsx"],
    plugins: { "react-refresh": reactRefresh },
    rules: { "react-refresh/only-export-components": "error" },
  },
  {
    // 設定ファイル・画面テスト（Playwright）は Node で動く。ゆるめに見る
    files: ["*.{js,ts}", "e2e/**/*.ts"],
    languageOptions: { globals: globals.node },
  },
);
