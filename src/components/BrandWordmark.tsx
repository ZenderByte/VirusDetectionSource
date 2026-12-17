interface BrandWordmarkProps {
  size?: 'sm' | 'lg';
  className?: string;
}

export function BrandWordmark({ size = 'sm', className = '' }: BrandWordmarkProps) {
  if (size === 'lg') {
    return (
      <span
        aria-label="ZENDERBYTE Virus Detection"
        className={`inline-flex flex-col sm:flex-row items-center sm:items-baseline gap-y-1.5 font-display font-black italic tracking-[-0.03em] leading-none text-[2.25rem] sm:text-[3.05rem] md:text-[3.5rem] whitespace-nowrap shrink-0 select-none ${className}`}
      >
        <span aria-hidden="true" className="inline-flex items-baseline">
          <span className="text-[#f3f4f6]">ZENDER</span>
          <span className="text-[#3b82f6]">BYTE</span>
        </span>
        <span
          aria-hidden="true"
          className="sm:ml-[0.3em] text-[0.52em] sm:text-[0.46em] font-extrabold tracking-[-0.01em] text-[#a1a1aa]"
        >
          Virus Detection
        </span>
      </span>
    );
  }

  return (
    <span
      aria-label="ZENDERBYTE Virus Detection"
      className={`inline-flex flex-col sm:flex-row items-start sm:items-baseline gap-0.5 sm:gap-0 font-display font-black italic tracking-[-0.03em] leading-none text-[0.95rem] sm:text-[1.1rem] whitespace-nowrap shrink-0 select-none ${className}`}
    >
      <span aria-hidden="true" className="inline-flex items-baseline">
        <span className="text-[#f3f4f6]">ZENDER</span>
        <span className="text-[#3b82f6]">BYTE</span>
      </span>
      <span
        aria-hidden="true"
        className="sm:ml-[0.34em] text-[0.62em] sm:text-[0.68em] font-extrabold tracking-[-0.005em] text-[#a1a1aa]"
      >
        Virus Detection
      </span>
    </span>
  );
}
