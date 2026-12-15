import type { CSSProperties } from "react";

export function ScoreRing({ score, label }: { score: number; label: string }) {
  const tone = score >= 80 ? "good" : score >= 50 ? "warn" : "bad";
  return (
    <div className={`score-ring ${tone}`} style={{ "--score": score } as CSSProperties} role="img" aria-label={`${label}: ${score}/100`}>
      <span>{score}</span><small>/100</small>
    </div>
  );
}
