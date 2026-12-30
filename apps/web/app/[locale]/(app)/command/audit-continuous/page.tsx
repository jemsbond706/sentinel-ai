import { AuditContinuous } from "../../../../intel/grc";
import { grc, type GrcProps } from "../../../../intel/server";

export default function Page(props: GrcProps) {
  return grc(props, (rights) => <AuditContinuous rights={rights} />);
}
