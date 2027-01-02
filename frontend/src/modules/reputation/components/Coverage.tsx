const nodes = [
  [103, 67, "VirusTotal"], [332, 52, "URLhaus"], [366, 171, "OpenPhish"],
  [220, 239, "AlienVault OTX"], [65, 176, "AbuseIPDB"],
] as const;

export function Coverage() {
  return (
    <section className="rep-coverage">
      <div>
        <div className="rep-caption">ANALYSIS COVERAGE</div>
        <h2>What do the sources report?</h2>
        <p>Available sources are queried based on the target type and accessibility. You can review the evidence behind each finding in the report.</p>
        <ul>
          <li><b>Blacklist</b> Known blocklist records</li>
          <li><b>Phishing</b> Phishing indicators</li>
          <li><b>Malware</b> Distribution and threat traces</li>
        </ul>
      </div>
      <svg viewBox="0 0 440 286" role="img" aria-label="Supported sources: VirusTotal, URLhaus, OpenPhish, AlienVault OTX, AbuseIPDB">
        <defs>
          <radialGradient id="rep-halo">
            <stop stopColor="#20c7d4" stopOpacity=".22"/><stop offset="1" stopColor="#169fea" stopOpacity="0"/>
          </radialGradient>
          <pattern id="rep-dots" width="15" height="15" patternUnits="userSpaceOnUse">
            <circle cx="1" cy="1" r="1" fill="#89c9ed" opacity=".17"/>
          </pattern>
        </defs>
        <rect width="440" height="286" fill="url(#rep-dots)" />
        <circle cx="220" cy="142" r="143" fill="url(#rep-halo)"/>
        {[54, 97, 135].map(r => <circle key={r} cx="220" cy="142" r={r} fill="none" stroke="#6aa3ce" opacity=".27" strokeDasharray={r === 97 ? "3 5" : undefined}/>)}
        {nodes.map(([x, y, name]) => (
          <g key={name}>
            <path d={`M220 142 L${x} ${y}`} stroke="#4389a6" strokeDasharray="4 4"/>
            <circle cx={(x + 220)/2} cy={(y + 142)/2} r="2.6" fill="#59e5e3"/>
            <rect x={x-57} y={y-15} width="114" height="30" rx="8" fill="#0d2037" stroke="#244868"/>
            <text x={x} y={y+4} textAnchor="middle" fontSize="12" fontWeight="600" fill="#c9e1fb">{name}</text>
          </g>
        ))}
        <circle cx="220" cy="142" r="40" stroke="#51d7df" fill="#0b3045"/>
        <path d="M220 120l18 7v13q0 14-18 24-18-10-18-24v-13Z" fill="#59e5e3" fillOpacity=".12" stroke="#79f7f2" strokeWidth="2"/>
        <path d="M212 141l6 6 11-12" fill="none" stroke="#71f0ea" strokeWidth="2.5" strokeLinecap="round"/>
      </svg>
    </section>
  );
}
