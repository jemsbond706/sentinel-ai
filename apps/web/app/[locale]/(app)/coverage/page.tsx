import { CoverageView } from "../../../intel/assets";
import { intel, type IntelProps } from "../../../intel/server";

export default function Page(props: IntelProps) {
  return intel(props, (ask) => <CoverageView tab={ask("tab")} />, "system");
}
