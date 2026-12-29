// The wall behind every screen: two sprayed tags in Permanent Marker. Decoration only, so it is hidden from
// screen readers and takes no pointer events. `quiet` fades it where people read content.
function Tag({ text, className, drips }: { text: string; className: string; drips: number[] }) {
  return (
    <svg className={`kc-tag ${className}`} viewBox="0 0 1000 230" aria-hidden="true" focusable="false">
      {drips.map((x, i) => (
        <rect key={i} className="kc-drip" x={x} y={150} width={9} height={28 + ((i * 37) % 55)} rx={4.5} />
      ))}
      <text className="kc-tag-outline" x="500" y="160" textAnchor="middle" textLength="940" lengthAdjust="spacingAndGlyphs">
        {text}
      </text>
      <text className="kc-tag-fill" x="500" y="160" textAnchor="middle" textLength="940" lengthAdjust="spacingAndGlyphs">
        {text}
      </text>
    </svg>
  );
}

export function Graffiti({ quiet }: { quiet: boolean }) {
  return (
    <div className={`kc-wall ${quiet ? 'kc-quiet' : ''}`} aria-hidden="true" data-testid="graffiti">
      <Tag text="F*** Censorship" className="kc-tag-1" drips={[148, 236, 402, 611, 790]} />
      <Tag text="F*** Big Bro" className="kc-tag-2" drips={[120, 318, 548, 702, 861]} />
    </div>
  );
}
