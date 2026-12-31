
interface CapabilityCardProps {
  code: string;
  number: string;
  title: string;
  description: string;
  icon: string;
}

export default function CapabilityCard({
  code,
  number,
  title,
  description,
  icon,
}: CapabilityCardProps) {
  return (
    <article className="domain-capability-card">
      <div className="domain-capability-top">
        <span className="domain-capability-icon">{icon}</span>
        <span className="domain-capability-number">{number}</span>
      </div>

      <span className="domain-capability-code">{code}</span>
      <h3>{title}</h3>
      <p>{description}</p>
      <span className="domain-capability-line" />
    </article>
  );
}
