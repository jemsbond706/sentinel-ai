import { AlertMail } from "../../../../intel/mail";
import { intel, type IntelProps } from "../../../../intel/server";

export default function Page(props: IntelProps) {
  return intel(props, () => <AlertMail />, "system");
}
