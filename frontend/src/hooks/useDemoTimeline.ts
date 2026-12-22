import { useCallback, useEffect, useRef, useState } from "react";

interface UseDemoTimelineOptions {
  durationSec?: number;
  loop?: boolean;
}

/**
 * Shared requestAnimationFrame timeline hook for dynamic 2D/3D demonstrations.
 */
export function useDemoTimeline({ durationSec = 12, loop = true }: UseDemoTimelineOptions = {}) {
  const [playing, setPlaying] = useState(false);
  const [progress, setProgress] = useState(0);
  const [speed, setSpeed] = useState(1);
  const lastTsRef = useRef<number | null>(null);

  useEffect(() => {
    if (!playing) {
      lastTsRef.current = null;
      return;
    }
    let rafId = 0;
    const step = (ts: number) => {
      if (lastTsRef.current !== null) {
        const dtSec = Math.min(0.1, (ts - lastTsRef.current) / 1000);
        setProgress((prev) => {
          const next = prev + (dtSec * speed) / durationSec;
          if (next >= 1) {
            if (loop) return next - 1;
            setPlaying(false);
            return 1;
          }
          return next;
        });
      }
      lastTsRef.current = ts;
      rafId = window.requestAnimationFrame(step);
    };
    rafId = window.requestAnimationFrame(step);
    return () => {
      window.cancelAnimationFrame(rafId);
      lastTsRef.current = null;
    };
  }, [playing, speed, durationSec, loop]);

  const togglePlay = useCallback(() => setPlaying((p) => !p), []);
  const reset = useCallback(() => {
    setPlaying(false);
    setProgress(0);
  }, []);
  const seek = useCallback((p: number) => {
    setProgress(Math.max(0, Math.min(1, p)));
  }, []);

  return { playing, progress, speed, setSpeed, togglePlay, reset, seek };
}
