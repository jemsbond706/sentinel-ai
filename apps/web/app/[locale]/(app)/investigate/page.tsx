import { Investigate } from "../../../intel/cases";
import { intel, type IntelProps } from "../../../intel/server";

export default function Page(props: IntelProps) {
  return intel(props, (ask) => <Investigate key={ask("kind") + ask("value") + ask("case")} kind={ask("kind")} value={ask("value")} caseId={ask("case")} />, "blue");
}
