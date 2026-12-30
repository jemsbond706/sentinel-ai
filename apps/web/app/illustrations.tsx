import type { PlaceId } from "./workspaces";

/** Line drawings for the workspace cards, one accent each (`currentColor`), no gradients or glow. */
const line = { fill: "none", stroke: "currentColor", strokeWidth: 2, strokeLinecap: "round" as const, strokeLinejoin: "round" as const };
const face = { fill: "var(--surface-2)", stroke: "currentColor", strokeWidth: 2, strokeLinejoin: "round" as const };

/** One server cabinet in isometric view; (x, y) is its nearest top corner. */
function Cabinet({ x, y }: { x: number; y: number }) {
  const row = (dy: number) => `M${x + 6} ${y + dy}l30 -15`;
  return <g>
    <path d={`M${x} ${y}l-44 -22 42 -21 44 22z`} {...face} /><path d={`M${x} ${y}v104l-44 -22v-104z`} {...face} /><path d={`M${x} ${y}l42 -21v104l-42 21z`} {...face} />
    <path d={`M${x - 26} ${y - 22}l24 -12 24 12 -24 12z`} {...line} strokeWidth={1.4} opacity={.5} />
    {[[14, 0], [28, 0]].map(([dy]) => <g key={dy}><circle cx={x + 9} cy={y + dy - 2} r="2.6" fill="var(--text)" /><path d={`M${x + 16} ${y + dy - 6}l18 -9`} {...line} strokeWidth={1.6} /></g>)}
    {[44, 51, 58, 65, 76, 83, 90].map((dy) => <path key={dy} d={row(dy)} {...line} strokeWidth={2.6} opacity={.45} />)}
    {[14, 20, 26, 68, 74].map((dy) => <path key={`l${dy}`} d={`M${x - 36} ${y - 18 + dy}l18 9`} {...line} strokeWidth={1.4} opacity={.5} />)}
  </g>;
}
function Rack() {
  return <><path d="M22 176l166 -83q8 -3 14 0l74 37q6 4 0 8l-166 82q-8 4 -14 0l-74 -36q-7 -4 0 -8z" {...line} opacity={.6} /><Cabinet x={212} y={57} /><Cabinet x={148} y={86} /><Cabinet x={84} y={115} /></>;
}
function Shield() {
  const traces = ["M96 74H78L58 52H42", "M92 104H70L56 118H12", "M94 132H72L50 158H28", "M100 158H84L64 198H48", "M204 74H222L242 52H258", "M208 104H230L244 94H288", "M206 132H228L250 148H278", "M200 158H216L236 182H252"];
  const ends = [[38, 52], [8, 118], [24, 158], [44, 198], [262, 52], [292, 94], [282, 148], [256, 182]];
  return <>{traces.map((d) => <path key={d} d={d} {...line} opacity={.85} />)}{ends.map(([x, y]) => <circle key={`${x}-${y}`} cx={x} cy={y} r="5" {...line} />)}
    <path d="M150 22c18 14 38 22 66 26v60c0 50-26 80-66 104-40-24-66-54-66-104V48c28-4 48-12 66-26z" {...face} strokeWidth={3.4} />
    <path d="M150 38c16 11 32 17 54 21v49c0 41-21 67-54 88-33-21-54-47-54-88V59c22-4 38-10 54-21z" {...line} strokeWidth={2} />
    <path d="M124 116l19 20 34-38" {...line} strokeWidth={4} /></>;
}
function Audit() {
  return <><circle cx="122" cy="112" r="86" {...line} strokeWidth={3} /><circle cx="122" cy="112" r="60" {...line} strokeWidth={2.4} /><circle cx="122" cy="112" r="32" {...line} /><circle cx="122" cy="112" r="6.5" fill="currentColor" />
    <path d="M122 6v52M122 82v12M122 130v12M122 166v52M16 112h52M92 112h12M140 112h12M176 112h34" {...line} strokeWidth={2.4} />
    <rect x="160" y="98" width="122" height="132" rx="8" {...face} strokeWidth={3} />
    {[126, 164, 202].map((y) => <g key={y}><rect x="178" y={y - 12} width="24" height="24" rx="5" {...line} strokeWidth={2.4} /><path d={`M184 ${y}l5 5 13-14`} {...line} strokeWidth={2.6} /><path d={`M214 ${y - 5}h52M214 ${y + 6}h40`} {...line} /></g>)}</>;
}
function Chip() {
  const pins = [94, 122, 150, 178, 206], nodes = [[150, 62], [202, 92], [202, 142], [150, 172], [98, 142], [98, 92]];
  return <>{pins.map((x) => <path key={x} d={`M${x} 26V-4M${x} 206v30`} {...line} strokeWidth={2.8} />)}{[62, 90, 118, 146, 174].map((y) => <path key={y} d={`M56 ${y}H20M244 ${y}h36`} {...line} strokeWidth={2.8} />)}
    <rect x="56" y="26" width="188" height="180" rx="18" {...face} strokeWidth={3.2} />
    <path d={`M${nodes.map((n) => n.join(" ")).join("L")}Z`} {...line} />{nodes.map(([x, y]) => <path key={`e${x}-${y}`} d={`M150 117L${x} ${y}`} {...line} />)}
    {[...nodes, [150, 117]].map(([x, y], i) => <circle key={i} cx={x} cy={y} r={i === 6 ? 13 : 11} {...face} strokeWidth={2.6} />)}</>;
}
/** The Director above the orchestrator and four teams of agents: one line of command, drawn as a tree. */
function Command() {
  return <><path d="M152 62v26M152 122v20M44 164v-22h216v22M116 142v22M188 142v22" {...line} strokeWidth={2.4} />
    <circle cx="152" cy="34" r="27" {...face} strokeWidth={3.2} /><path d="M141 34l8 8 15-17" {...line} strokeWidth={3.4} />
    <rect x="104" y="88" width="96" height="34" rx="8" {...face} strokeWidth={2.8} /><path d="M120 105h64" {...line} strokeWidth={2.6} opacity={.6} />
    {[44, 116, 188, 260].map((x) => <g key={x}><rect x={x - 28} y="164" width="56" height="46" rx="8" {...face} strokeWidth={2.6} /><path d={`M${x - 12} 184h.5M${x + 12} 184h.5M${x - 9} 197h18`} {...line} strokeWidth={2.8} /></g>)}</>;
}
const drawings: Record<PlaceId, [() => React.ReactNode, string]> = { system: [Rack, "0 0 300 236"], blue: [Shield, "0 10 300 214"], red: [Audit, "8 0 282 236"], ai: [Chip, "12 -8 276 250"], command: [Command, "4 0 296 218"] };

export function WorkspaceArt({ id }: { id: PlaceId }) {
  const [Drawing, box] = drawings[id];
  return <svg className="ws-art" viewBox={box} aria-hidden="true" focusable="false"><Drawing /></svg>;
}
