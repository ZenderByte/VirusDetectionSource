interface BrandIconProps {
  className?: string;
}

export function BrandIcon({ className = 'w-8 h-8' }: BrandIconProps) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 64 64"
      className={className}
      aria-hidden="true"
    >
      <rect
        x="2"
        y="2"
        width="60"
        height="60"
        rx="18"
        ry="18"
        fill="#141414"
        stroke="#38383a"
        strokeWidth="2"
      />
      <circle cx="32" cy="32" r="20" fill="none" stroke="#3b82f6" strokeWidth="4" />
    </svg>
  );
}
