import { mobileFacts, type assessmentCopy } from "../../../assessment-copy";

type Choice = { unknown: string; yes: string; no: string };

/** One checklist line: not checked / yes / no. Unchecked facts are never turned into findings. */
export function FactSelect({ name, label, value, t }: { name: string; label: string; value?: boolean; t: Choice }) {
  return (
    <label className="as-fact">
      <span>{label}</span>
      <select name={`fact:${name}`} defaultValue={value === true ? "yes" : value === false ? "no" : ""}>
        <option value="">{t.unknown}</option><option value="yes">{t.yes}</option><option value="no">{t.no}</option>
      </select>
    </label>
  );
}

type T = (typeof assessmentCopy)["en"];
export function MobileFields({ t, value }: { t: T; value?: { name: string; owner: string; platform: string; model: string; os_version: string; patch_level: string | null; facts: Record<string, boolean>; notes: string } }) {
  return <>
    <div className="as-grid">
      <label>{t.phone.name}<input name="name" required minLength={2} maxLength={120} defaultValue={value?.name} /></label>
      <label>{t.phone.owner}<input name="owner" maxLength={120} defaultValue={value?.owner} /></label>
      <label>{t.phone.platform}<select name="platform" defaultValue={value?.platform ?? "android"}>{["android", "ios", "other"].map((p) => <option key={p} value={p}>{t.platformName[p]}</option>)}</select></label>
      <label>{t.phone.model}<input name="model" maxLength={80} defaultValue={value?.model} /></label>
      <label>{t.phone.os}<input name="os_version" maxLength={40} pattern="[0-9A-Za-z.\- ]*" placeholder="14" defaultValue={value?.os_version} /></label>
      <label>{t.phone.patch}<input type="date" name="patch_level" defaultValue={value?.patch_level ?? ""} /></label>
    </div>
    <fieldset className="as-facts"><legend>{t.checklist}</legend>
      {mobileFacts.map((f) => <FactSelect key={f} name={f} label={t.mobileFact[f]} value={value?.facts[f]} t={t} />)}
    </fieldset>
    <label>{t.phone.notes}<textarea name="notes" maxLength={2000} rows={2} defaultValue={value?.notes} /></label>
  </>;
}
