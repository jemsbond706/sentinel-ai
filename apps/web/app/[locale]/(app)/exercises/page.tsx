import { Exercises } from "../../../intel/assurance";
import { intel, type IntelProps } from "../../../intel/server";

export default function Page(props: IntelProps) {
  return intel(props, () => <Exercises />, "blue");
}
