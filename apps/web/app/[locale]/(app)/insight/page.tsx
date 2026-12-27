import { Insight } from "../../../intel/desk";
import { intel, type IntelProps } from "../../../intel/server";

export default function Page(props: IntelProps) {
  return intel(props, (ask) => <Insight key={ask("tab")} tab={ask("tab")} />);
}
