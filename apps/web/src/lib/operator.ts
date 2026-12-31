// Who runs this installation. Filled in by the operator (infra/production/.env); nothing is
// made up here: what is missing is shown as missing.

export interface Operator {
  name: string;
  registration: string;
  address: string;
  email: string;
  phone: string;
  privacyEmail: string;
  dataLocation: string;
  /** The day a lawyer approved the public texts (YYYY-MM-DD); empty while they are a draft. */
  textsApprovedOn: string;
}

type Env = Record<string, string | undefined>;

export function operatorFromEnv(env: Env): Operator {
  const v = (name: string) => (env[name] ?? "").trim();
  const day = v("OPERATOR_TEXTS_APPROVED_ON");
  return {
    name: v("OPERATOR_NAME"),
    registration: v("OPERATOR_REGISTRATION"),
    address: v("OPERATOR_ADDRESS"),
    email: v("OPERATOR_EMAIL"),
    phone: v("OPERATOR_PHONE"),
    privacyEmail: v("OPERATOR_PRIVACY_EMAIL") || v("OPERATOR_EMAIL"),
    dataLocation: v("OPERATOR_DATA_LOCATION"),
    textsApprovedOn: /^\d{4}-\d{2}-\d{2}$/.test(day) ? day : "",
  };
}

/** What a company must say about itself before the public texts can be used. */
export function isComplete(o: Operator): boolean {
  return Boolean(o.name && o.registration && o.address && o.email);
}
