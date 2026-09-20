import type { ReactNode } from "react";

type FormSectionProps = {
  title: string;
  description: string;
  children: ReactNode;
  className?: string;
};

export function FormSection({
  title,
  description,
  children,
  className = ""
}: FormSectionProps) {
  return (
    <section className={`formSection ${className}`.trim()}>
      <div className="formSectionHeader">
        <div className="formSectionCopy">
          <h3>{title}</h3>
          <p>{description}</p>
        </div>
      </div>
      <div className="formSectionBody">{children}</div>
    </section>
  );
}
