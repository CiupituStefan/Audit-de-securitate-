import { notFound } from "next/navigation";

// Unknown addresses under a language: the translated "not found" page.
export default function UnknownPage() {
  notFound();
}
