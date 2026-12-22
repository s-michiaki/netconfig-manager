import { useCallback, useRef } from "react";

/**
 * 古い応答を捨てるための連番。要求を出すたびに呼び、返った関数が false なら、
 * あとから別の要求を出しているので応答（成功も失敗も）を使わない
 */
export function useLatest() {
  const seq = useRef(0);
  return useCallback(() => {
    const mine = ++seq.current;
    return () => mine === seq.current;
  }, []);
}
