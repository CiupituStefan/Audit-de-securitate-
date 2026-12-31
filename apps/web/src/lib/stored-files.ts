/** Sprint 23: the stored files as a whole. Numbers and names of keys, no file and no client. */

export const FILE_KINDS = [
  "authorization_documents",
  "technical_evidence",
  "operation_files",
  "library_document_versions",
  "vulnerability_documents",
  "report_pdf",
  "report_html",
  "signed_reports",
  "signature_validations",
  "draft_pdf",
  "draft_html",
  "data_export_parts",
] as const;

export const FILE_PROBLEMS = ["missing", "damaged", "no_key", "refused"] as const;

export interface StoredFiles {
  total: number;
  never_checked: number;
  late: number;
  days: number;
  oldest_check_at: string | null;
  last_check_at: string | null;
  keys: { name: string; files: number; current: boolean }[];
  problems: {
    source: (typeof FILE_KINDS)[number];
    result: (typeof FILE_PROBLEMS)[number];
    count: number;
    since: string;
  }[];
}

export type FilesState = "problems" | "late" | "waiting" | "empty" | "fine";

/** The one thing to say first: what is wrong, then what is not known, then that all is well. */
export function filesState(f: StoredFiles): FilesState {
  if (f.problems.length > 0) return "problems";
  if (f.late > 0) return "late";
  if (f.total === 0) return "empty";
  return f.never_checked > 0 ? "waiting" : "fine";
}

/** Files that were found with a key other than the current one. */
export const earlierFiles = (f: StoredFiles): number => f.keys.reduce((n, k) => n + (k.current ? 0 : k.files), 0);
