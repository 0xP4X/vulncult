import { Component, type ReactNode } from 'react';
import { Container } from './Container';
import { Button, ButtonLink } from './Button';

interface State {
  error: Error | null;
}

/**
 * Catches render errors and failed page-chunk loads (common right after a
 * deploy, when an open tab asks for files that no longer exist) so the page
 * explains itself instead of staying blank. Resets when the route changes.
 */
export class RouteErrorBoundary extends Component<{ children: ReactNode; resetKey: string }, State> {
  state: State = { error: null };

  static getDerivedStateFromError(error: Error): State {
    return { error };
  }

  componentDidUpdate(prev: { resetKey: string }) {
    if (prev.resetKey !== this.props.resetKey && this.state.error) {
      this.setState({ error: null });
    }
  }

  render() {
    const { error } = this.state;
    if (!error) return this.props.children;
    const chunk = /dynamically imported module|Loading chunk|Importing a module script failed/i.test(error.message);
    return (
      <Container className="max-w-xl py-16">
        <div className="rounded-md border border-line bg-surface p-6 sm:p-8">
          <h1 className="text-[1.2rem] font-semibold text-ink">
            {chunk ? 'VulnCult was updated' : 'This page could not be shown'}
          </h1>
          <p className="mt-2 text-[0.85rem] leading-6 text-muted">
            {chunk
              ? 'A new version was released while this tab was open. Reload to get the latest files; nothing you saved is lost.'
              : 'Something went wrong while drawing this page. Reloading usually fixes it. If it keeps happening, let us know which page you were on.'}
          </p>
          <div className="mt-6 flex flex-wrap gap-2.5">
            <Button size="sm" onClick={() => window.location.reload()}>
              Reload page
            </Button>
            <ButtonLink to="/" size="sm" variant="secondary">
              Go to home
            </ButtonLink>
          </div>
        </div>
      </Container>
    );
  }
}
