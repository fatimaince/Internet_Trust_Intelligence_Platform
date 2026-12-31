
import CapabilityCard from "./CapabilityCard";

const capabilities = [
  {
    code: "DNS",
    number: "01",
    title: "DNS Intelligence",
    description: "DNS records and domain routing information.",
    icon: "⌘",
  },
  {
    code: "RDAP",
    number: "02",
    title: "Domain Registration",
    description: "Registration details and domain ownership data.",
    icon: "◎",
  },
  {
    code: "TLS",
    number: "03",
    title: "TLS Security",
    description: "Certificate validity and connection security.",
    icon: "◇",
  },
  {
    code: "CT",
    number: "04",
    title: "Certificate Transparency",
    description: "Public certificate records and domain history.",
    icon: "◈",
  },
];

export default function DomainCapabilities() {
  return (
    <section className="domain-capabilities-section">
      <div className="domain-section-heading">
        <div>
          <span className="domain-section-kicker">
            INTELLIGENCE LAYERS
          </span>
          <h2>One domain. Multiple perspectives.</h2>
        </div>

        <p>
          Explore the technical and security signals
          that reveal the trust behind a domain.
        </p>
      </div>

      <div className="domain-capabilities">
        {capabilities.map((item) => (
          <CapabilityCard key={item.code} {...item} />
        ))}
      </div>
    </section>
  );
}
