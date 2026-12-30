import { Remediation } from "../../../../intel/grc-controls";
import { grc, type GrcProps } from "../../../../intel/server";

export default function Page(props: GrcProps) {
  return grc(props, (rights) => <Remediation rights={rights} />);
}
