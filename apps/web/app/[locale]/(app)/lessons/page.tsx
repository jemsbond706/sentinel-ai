import { Lessons } from "../../../intel/cases";
import { intel, type IntelProps } from "../../../intel/server";

export default function Page(props: IntelProps) {
  return intel(props, () => <Lessons />, "blue");
}
