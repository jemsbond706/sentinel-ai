import { RuleCenter } from "../../../intel/rule-center";
import { intel, type IntelProps } from "../../../intel/server";

export default function Page(props: IntelProps) {
  return intel(props, () => <RuleCenter />, "blue");
}
