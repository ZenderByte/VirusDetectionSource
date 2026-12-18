import { useCallback, useEffect, useRef, useState } from 'react';

export function useCopiedState<T extends string = string>(durationMs = 1500) {
  const [copiedKey, setCopiedKey] = useState<T | null>(null);
  const timerRef = useRef<number | null>(null);

  const clearTimer = useCallback(() => {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
  }, []);

  const markCopied = useCallback(
    (key: T) => {
      clearTimer();
      setCopiedKey(key);
      timerRef.current = window.setTimeout(() => {
        timerRef.current = null;
        setCopiedKey(null);
      }, durationMs);
    },
    [clearTimer, durationMs]
  );

  useEffect(() => clearTimer, [clearTimer]);

  return { copiedKey, markCopied };
}
