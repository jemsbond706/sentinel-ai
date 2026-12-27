import { Assurance } from "../../../intel/assurance";
import { intel, type IntelProps } from "../../../intel/server";

export default function Page(props: IntelProps) {
  return intel(props, (ask) => <Assurance key={ask("standard")} start={ask("standard")} />, "red");
}
