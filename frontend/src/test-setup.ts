// 単体テストの共通の準備（vite.config.ts の test.setupFiles）。テストのたびに画面と localStorage を片付ける
import { cleanup } from "@testing-library/react";
import { afterEach } from "vitest";

// jsdom には canvas が無い（xterm を読み込む画面のファイルで警告が出るため、使わないことを明示する）
HTMLCanvasElement.prototype.getContext = () => null;

afterEach(() => {
  cleanup();
  localStorage.clear();
});
