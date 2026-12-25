import { DataCenter } from "../../../intel/datacenter";
import { intel, type IntelProps } from "../../../intel/server";

export default function Page(props: IntelProps) {
  return intel(props, (ask) => <DataCenter key={ask("tab")} start={ask("tab")} />, "system");
}
