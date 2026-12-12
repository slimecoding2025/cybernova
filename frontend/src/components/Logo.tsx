export function Logo({ size = 28 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden>
      <path d="M16 2.5 28.5 9.5v13L16 29.5 3.5 22.5v-13z" fill="none" stroke="#00E5FF" strokeWidth="1.4" />
      <path d="M16 8l7 4v8l-7 4-7-4v-8z" fill="#6D28D9" fillOpacity=".55" stroke="#8B5CF6" strokeWidth="1" />
      <circle cx="16" cy="16" r="2.6" fill="#EAF4FF" />
    </svg>
  );
}
