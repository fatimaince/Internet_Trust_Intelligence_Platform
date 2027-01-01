interface RiskEvolutionProps {
  history: {
    date: string;
    score: number;
  }[];
}

export default function RiskEvolution({
  history,
}: RiskEvolutionProps) {
  return (
    <section className="trend-section">
      <h2>Risk Evolution</h2>

      {history.length === 0 ? (
        <p>No historical risk data available.</p>
      ) : (
        <div className="risk-history">
          {history.map((item, index) => (
            <div className="risk-history-item" key={`${item.date}-${index}`}>
              <span>{item.date}</span>

              <div className="risk-history-track">
                <div
                  className="risk-history-fill"
                  style={{
                    width: `${Math.min(
                      100,
                      Math.max(0, item.score)
                    )}%`,
                  }}
                />
              </div>

              <strong>{item.score}</strong>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
