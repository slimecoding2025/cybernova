/** CYBERNOVA mark: an open orbit ring around a solid core, with one satellite in the gap. */
export function Logo({ size = 28 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" aria-hidden>
      <path d="M32 6a26 26 0 1 0 26 26" fill="none" stroke="#ECE7DC" strokeWidth="5" strokeLinecap="butt" />
      <circle cx="32" cy="32" r="10" fill="#C8F25C" />
      <rect x="47" y="11" width="10" height="10" transform="rotate(45 52 16)" fill="#C8F25C" />
    </svg>
  );
}
