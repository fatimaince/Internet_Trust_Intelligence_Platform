export function getErrorMessage(error: unknown): string {
  const raw = error instanceof Error
    ? error.message
    : typeof error === "string"
      ? error
      : "";

  if (!raw) return "An unexpected error occurred.";
  if (/[ğüşöçıİĞÜŞÖÇ]/.test(raw)) {
    return "The request could not be completed. Check the target and try again.";
  }
  return raw;
}
