
interface DomainHeroProps {
  children: React.ReactNode;
}

export default function DomainHero({ children }: DomainHeroProps) {
  return (
    <section className="domain-hero">
      <div className="domain-hero-content">
        <div className="domain-eyebrow">
          <span className="domain-eyebrow-dot" />
          INTERNET TRUST INTELLIGENCE
          <span className="domain-eyebrow-divider">/</span>
          DOMAIN MODULE
        </div>

        <h1>
          Understand the trust
          <br />
          <span>behind every domain.</span>
        </h1>

        <p className="domain-description">
          Discover the digital identity behind every domain.
          Explore technical infrastructure, security signals,
          and potential risks in one place.
        </p>

        {children}
      </div>

      <div className="domain-hero-visual">
        <div className="domain-orbit orbit-one" />
        <div className="domain-orbit orbit-two" />
        <div className="domain-orbit orbit-three" />

        <div className="domain-globe">
          <div className="domain-globe-core">D</div>
        </div>

        <span className="domain-node node-one" />
        <span className="domain-node node-two" />
        <span className="domain-node node-three" />

        <span className="domain-visual-label visual-label-one">
          DNS RECORDS
        </span>
        <span className="domain-visual-label visual-label-two">
          TRUST SIGNALS
        </span>
        <span className="domain-visual-label visual-label-three">
          DIGITAL IDENTITY
        </span>
      </div>
    </section>
  );
}
