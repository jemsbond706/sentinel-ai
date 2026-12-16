/**
 * Device pictures for the live maps: drawn to look like the real thing (a rack server, a router with antennas, a
 * switch with ports, a firewall wall), so a person recognises a device without a legend. Vendors are shown by
 * name in a colour close to their brand; no vendor logo is copied.
 */

export type DeviceKind = "server" | "router" | "switch" | "firewall" | "vm" | "other" | "collector" | "source" | "internet" | "hostname" | "nazar";

// 24 × 24 outlines (stroke 1.6), each made for this product.
export const ICON_PATHS: Record<DeviceKind, string> = {
  server: "M5 3h14v5H5z M5 9.5h14v5H5z M5 16h14v5H5z M8 5.5h.01 M8 12h.01 M8 18.5h.01 M11.5 5.5h5 M11.5 12h5 M11.5 18.5h5",
  router: "M3 13h18v7H3z M7 13 5.5 5 M17 13l1.5-8 M4 4.5c1-1 2-1 3 0 M17 4.5c1-1 2-1 3 0 M6.5 16.5h.01 M9.5 16.5h.01 M13 16.5h5",
  switch: "M2 8h20v9H2z M4.5 11h2.5v2.5H4.5z M8.5 11H11v2.5H8.5z M12.5 11H15v2.5h-2.5z M16.5 11H19v2.5h-2.5z M4.5 15.2h14.5",
  firewall: "M3 4h18v16H3z M3 9.3h18 M3 14.6h18 M9 4v5.3 M15 4v5.3 M6 9.3v5.3 M12 9.3v5.3 M18 9.3v5.3 M9 14.6V20 M15 14.6V20",
  vm: "M3 4h18v12H3z M8.5 20h7 M12 16v4 M8.5 8.2 12 6.4l3.5 1.8-3.5 1.8z M8.5 8.2v3.6L12 13.6l3.5-1.8V8.2 M12 10v3.6",
  other: "M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3z M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6 M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3",
  collector: "M12 13v7 M8 20.5h8 M5.2 6.8a9.5 9.5 0 0 1 13.6 0 M7.8 9.4a5.8 5.8 0 0 1 8.4 0 M10.4 12a2.2 2.2 0 0 1 3.2 0",
  source: "M6 2.5h8.5L19 7v14.5H6z M14 2.5V7h5 M8.8 11h7.4 M8.8 14.3h7.4 M8.8 17.6h4.6",
  internet: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z M3 12h18 M12 3c2.5 2.6 3.8 5.6 3.8 9s-1.3 6.4-3.8 9 M12 3c-2.5 2.6-3.8 5.6-3.8 9s1.3 6.4 3.8 9",
  hostname: "M3 4.5h18v15H3z M3 8.5h18 M5.8 6.5h.01 M8.3 6.5h.01 M7 13l2.2 3 2.3-3.5 2.3 3.5 2.2-3",
  nazar: "M2 12c2.8-4.6 6.2-7 10-7s7.2 2.4 10 7c-2.8 4.6-6.2 7-10 7s-7.2-2.4-10-7z M12 8.6a3.4 3.4 0 1 0 0 6.8 3.4 3.4 0 0 0 0-6.8z",
};

export const VENDOR_COLORS: Record<string, string> = {
  fortinet: "#ee3124", cisco: "#1ba0d7", mikrotik: "#5aa0ff", paloalto: "#fa582d", checkpoint: "#e6007e",
  huawei: "#e60012", juniper: "#84b135", sophos: "#3d8bff", microsoft: "#00a4ef", linux: "#f5c518", hp: "#0096d6",
  dell: "#2f9be0", arista: "#4f86c6", aruba: "#ff8300", sonicwall: "#f2a900", qnap: "#3d9be9", hikvision: "#e0262d",
  dahua: "#e94d26", ubiquiti: "#4aa3ff", vmware: "#7fb800", f5: "#e4002b", opnsense: "#d94f00", pfsense: "#3077c9",
};

export const VENDOR_NAMES: Record<string, string> = {
  fortinet: "Fortinet", cisco: "Cisco", mikrotik: "MikroTik", paloalto: "Palo Alto", checkpoint: "Check Point",
  huawei: "Huawei", juniper: "Juniper", sophos: "Sophos", microsoft: "Windows", linux: "Linux", hp: "HPE",
  dell: "Dell", arista: "Arista", aruba: "Aruba", sonicwall: "SonicWall", qnap: "QNAP", hikvision: "Hikvision",
  dahua: "Dahua", ubiquiti: "Ubiquiti", vmware: "VMware", f5: "F5", opnsense: "OPNsense", pfsense: "pfSense",
  brocade: "Brocade", citrix: "Citrix", dlink: "D-Link", extreme: "Extreme", freebsd: "FreeBSD", h3c: "H3C",
  ibm: "IBM", netgear: "Netgear", nokia: "Nokia",
};

export const vendorName = (key: string | null | undefined) => (key ? VENDOR_NAMES[key] ?? key : null);
export const toKind = (kind: string): DeviceKind => (kind in ICON_PATHS ? (kind as DeviceKind) : "other");

const cache = new Map<DeviceKind, Path2D>();
function path(kind: DeviceKind) {
  let p = cache.get(kind);
  if (!p) cache.set(kind, (p = new Path2D(ICON_PATHS[kind])));
  return p;
}

/**
 * A device tile on a canvas: dark rounded square, its picture, a ring in the state colour and a status dot.
 * `size` is the tile's side in pixels.
 */
export function drawDevice(
  c: CanvasRenderingContext2D, kind: DeviceKind, x: number, y: number, size: number,
  ring: string, options: { dot?: string; fill?: string; icon?: string; alpha?: number; dashed?: boolean } = {},
) {
  const half = size / 2;
  c.save();
  c.globalAlpha = options.alpha ?? 1;
  c.beginPath(); c.roundRect(x - half, y - half, size, size, size * 0.24);
  c.fillStyle = options.fill ?? "#0b1a2e"; c.fill();
  c.lineWidth = Math.max(1.4, size / 16); c.strokeStyle = ring;
  if (options.dashed) c.setLineDash([3, 3]);
  c.stroke(); c.setLineDash([]);
  const scale = (size * 0.66) / 24;
  c.translate(x - 12 * scale, y - 12 * scale); c.scale(scale, scale);
  c.lineWidth = 1.6; c.lineCap = "round"; c.lineJoin = "round"; c.strokeStyle = options.icon ?? "#e6eef9";
  c.stroke(path(kind));
  c.restore();
  if (options.dot) {
    c.beginPath(); c.arc(x + half - 1, y - half + 1, Math.max(3, size / 9), 0, Math.PI * 2);
    c.fillStyle = options.dot; c.fill(); c.lineWidth = 1.5; c.strokeStyle = "#050b16"; c.stroke();
  }
}

/** Two lines under a tile: the device name and, when known, the vendor in its colour. */
export function drawCaption(c: CanvasRenderingContext2D, x: number, y: number, name: string, vendor: string | null, max: number, align: CanvasTextAlign = "center") {
  const cut = (text: string) => (text.length > max ? text.slice(0, max - 1) + "…" : text);
  c.textAlign = align;
  c.font = "600 11px system-ui, sans-serif"; c.fillStyle = "#dbe6f4"; c.fillText(cut(name), x, y);
  if (vendor) {
    c.font = "800 9.5px system-ui, sans-serif"; c.fillStyle = VENDOR_COLORS[vendor] ?? "#9fb3c8";
    c.fillText((vendorName(vendor) ?? vendor).toUpperCase(), x, y + 12);
  }
}

/** The same pictures for HTML legends. */
export function DeviceIcon({ kind, size = 18, color = "currentColor" }: { kind: DeviceKind; size?: number; color?: string }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth={1.6} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d={ICON_PATHS[kind]} />
    </svg>
  );
}
