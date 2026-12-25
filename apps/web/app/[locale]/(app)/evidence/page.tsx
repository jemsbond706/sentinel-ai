import { Evidence } from "../../../intel/cases";
import { intel, type IntelProps } from "../../../intel/server";

export default function Page(props: IntelProps) {
  return intel(props, () => <Evidence />, "blue");
}
