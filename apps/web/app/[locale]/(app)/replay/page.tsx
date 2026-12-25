import { Replay } from "../../../intel/replay";
import { intel, type IntelProps } from "../../../intel/server";

export default function Page(props: IntelProps) {
  return intel(props, (ask) => <Replay from={ask("from")} to={ask("to")} />, "blue");
}
