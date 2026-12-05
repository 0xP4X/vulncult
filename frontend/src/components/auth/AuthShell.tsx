import type { ReactNode } from 'react';
import { Container } from '../ui/Container';
import { AccountScene } from '../graphics/AccountScene';

export interface AuthAside {
  title: string;
  body: ReactNode;
}

/**
 * Shared frame for sign-in, registration, password reset and email
 * verification. With an aside, the form sits beside an illustrated navy
 * panel (a compact band above the form on smaller screens); without one,
 * only the form shows.
 */
export function AuthShell({ aside, children }: { aside?: AuthAside; children: ReactNode }) {
  if (!aside) {
    return (
      <section className="instrument-grid border-b border-line py-10 sm:py-14">
        <Container>
          <div className="mx-auto max-w-md">
            <div className="w-full rounded-md border border-line bg-surface p-6 shadow-soft sm:p-8">{children}</div>
          </div>
        </Container>
      </section>
    );
  }

  return (
    <section className="instrument-grid border-b border-line py-8 sm:py-12">
      <Container>
        <div className="mx-auto grid max-w-md overflow-hidden rounded-lg border border-line bg-surface shadow-soft lg:max-w-6xl lg:grid-cols-[minmax(0,1fr)_28rem]">
          <div className="auth-art flex flex-col lg:min-h-[38rem] lg:justify-between lg:p-10">
            <div className="flex flex-1 items-center justify-center">
              <AccountScene />
            </div>
            <div className="auth-art-copy relative hidden max-w-md lg:block">
              <h2 className="text-[1.4rem] font-semibold leading-tight text-white">{aside.title}</h2>
              <div className="mt-3 text-[0.88rem] leading-6 text-[#b7c3cf]">{aside.body}</div>
            </div>
          </div>
          <div className="flex flex-col justify-center p-6 sm:p-8 lg:p-10">{children}</div>
        </div>
      </Container>
    </section>
  );
}
