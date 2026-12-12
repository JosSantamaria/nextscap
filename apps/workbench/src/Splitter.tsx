// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 jossantamaria

import { useRef } from "react";

interface Props {
  width: number;
  min: number;
  max: number;
  onChange: (width: number) => void;
  onReset: () => void;
}

const clamp = (v: number, lo: number, hi: number) => Math.min(hi, Math.max(lo, v));

/**
 * Vertical drag handle between the sidebar and the content.
 * Mouse/touch: drag. Keyboard: arrows (Shift = larger step), Home/End. Double click resets.
 */
export function Splitter({ width, min, max, onChange, onReset }: Props) {
  const dragging = useRef(false);

  return (
    <div
      className="splitter"
      role="separator"
      aria-orientation="vertical"
      aria-label="Resize sidebar"
      aria-valuenow={Math.round(width)}
      aria-valuemin={min}
      aria-valuemax={max}
      tabIndex={0}
      onPointerDown={(e) => {
        dragging.current = true;
        e.currentTarget.setPointerCapture(e.pointerId);
        e.preventDefault();
      }}
      onPointerMove={(e) => {
        if (!dragging.current) return;
        const left = e.currentTarget.parentElement?.getBoundingClientRect().left ?? 0;
        onChange(clamp(e.clientX - left, min, max));
      }}
      onPointerUp={(e) => {
        dragging.current = false;
        e.currentTarget.releasePointerCapture(e.pointerId);
      }}
      onDoubleClick={onReset}
      onKeyDown={(e) => {
        const step = e.shiftKey ? 64 : 16;
        if (e.key === "ArrowLeft") onChange(clamp(width - step, min, max));
        else if (e.key === "ArrowRight") onChange(clamp(width + step, min, max));
        else if (e.key === "Home") onChange(min);
        else if (e.key === "End") onChange(max);
        else return;
        e.preventDefault();
      }}
    />
  );
}
