import { PurpleView } from "../../../intel/defence";
import { intel, type IntelProps } from "../../../intel/server";

export default function Page(props: IntelProps) {
  return intel(props, (_, ws) => <PurpleView key={ws} side={ws === "red" ? "red" : "blue"} />);
}
