interface ExecutiveSummaryProps {
  summary: string;
}

export default function ExecutiveSummary({
  summary,
}: ExecutiveSummaryProps) {
  return (
    <section className="executive-summary">
      <h2>Executive Summary</h2>
      <p>{summary || "No summary available."}</p>
    </section>
  );
}
