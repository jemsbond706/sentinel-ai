import { ControlPage } from "../../../../../intel/grc-controls";
import { splitRef } from "../../../../../intel/grc-logic";
import { grc, type GrcProps } from "../../../../../intel/server";

/** One control instance: "assignment/control", as two segments (the API's own links) or as one with an encoded slash. */
export default function Page(props: GrcProps) {
  return grc(props, (rights, ref) => { const found = splitRef(ref); return <ControlPage rights={rights} assignment={found?.assignment ?? ""} control={found?.control ?? ""} />; });
}
