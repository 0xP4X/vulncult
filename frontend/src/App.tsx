import { lazy, Suspense, type ReactNode } from 'react';
import { Navigate, Route, Routes } from 'react-router-dom';
import { Layout } from './components/layout/Layout';
import { PageLoader, WithMinLoading } from './components/ui/PageLoader';

const HomePage = lazy(() => import('./pages/HomePage').then((module) => ({ default: module.HomePage })));
const ModulesPage = lazy(() =>
  import('./pages/ModulesPage').then((module) => ({ default: module.ModulesPage })),
);
const PricingPage = lazy(() =>
  import('./pages/PricingPage').then((module) => ({ default: module.PricingPage })),
);
const AccountLayout = lazy(() =>
  import('./pages/account/AccountLayout').then((module) => ({ default: module.AccountLayout })),
);
const AccountOverviewPage = lazy(() =>
  import('./pages/account/OverviewPage').then((module) => ({ default: module.AccountOverviewPage })),
);
const AccountReportsPage = lazy(() =>
  import('./pages/account/ReportsPage').then((module) => ({ default: module.AccountReportsPage })),
);
const NewAssessmentPage = lazy(() =>
  import('./pages/account/NewAssessmentPage').then((module) => ({ default: module.NewAssessmentPage })),
);
const FindingsPage = lazy(() =>
  import('./pages/account/FindingsPage').then((module) => ({ default: module.FindingsPage })),
);
const AssetsPage = lazy(() =>
  import('./pages/account/AssetsPage').then((module) => ({ default: module.AssetsPage })),
);
const BillingPage = lazy(() =>
  import('./pages/account/BillingPage').then((module) => ({ default: module.BillingPage })),
);
const ApiAccessPage = lazy(() =>
  import('./pages/account/ApiAccessPage').then((module) => ({ default: module.ApiAccessPage })),
);
const SettingsPage = lazy(() =>
  import('./pages/account/SettingsPage').then((module) => ({ default: module.SettingsPage })),
);
const ExceptionsPage = lazy(() =>
  import('./pages/account/ExceptionsPage').then((module) => ({ default: module.ExceptionsPage })),
);
const SchedulesPage = lazy(() =>
  import('./pages/account/SchedulesPage').then((module) => ({ default: module.SchedulesPage })),
);
const AuditPage = lazy(() =>
  import('./pages/account/AuditPage').then((module) => ({ default: module.AuditPage })),
);
const CheckoutPage = lazy(() =>
  import('./pages/account/CheckoutPage').then((module) => ({ default: module.CheckoutPage })),
);
const PasswordResetPage = lazy(() =>
  import('./pages/account/PasswordResetPage').then((module) => ({ default: module.PasswordResetPage })),
);
const VerifyEmailPage = lazy(() =>
  import('./pages/account/VerifyEmailPage').then((module) => ({ default: module.VerifyEmailPage })),
);
const ContactSalesPage = lazy(() =>
  import('./pages/ContactSalesPage').then((module) => ({ default: module.ContactSalesPage })),
);
const HistoryPage = lazy(() =>
  import('./pages/HistoryPage').then((module) => ({ default: module.HistoryPage })),
);
const IntelligencePage = lazy(() =>
  import('./pages/IntelligencePage').then((module) => ({ default: module.IntelligencePage })),
);
const AdvisoryDetailPage = lazy(() =>
  import('./pages/AdvisoryDetailPage').then((module) => ({ default: module.AdvisoryDetailPage })),
);
const DocsIndexPage = lazy(() =>
  import('./pages/DocsIndexPage').then((module) => ({ default: module.DocsIndexPage })),
);
const DocsPage = lazy(() =>
  import('./pages/DocsPage').then((module) => ({ default: module.DocsPage })),
);
const McpPage = lazy(() =>
  import('./pages/McpPage').then((module) => ({ default: module.McpPage })),
);
const CLIPage = lazy(() =>
  import('./pages/CLIPage').then((module) => ({ default: module.CLIPage })),
);
const TeamPage = lazy(() =>
  import('./pages/account/TeamPage').then((module) => ({ default: module.TeamPage })),
);
const OrganizationPage = lazy(() =>
  import('./pages/account/OrganizationPage').then((module) => ({ default: module.OrganizationPage })),
);
const LegalIndexPage = lazy(() =>
  import('./pages/LegalIndexPage').then((module) => ({ default: module.LegalIndexPage })),
);
const LegalDocumentPage = lazy(() =>
  import('./pages/LegalDocumentPage').then((module) => ({ default: module.LegalDocumentPage })),
);
const TrustPage = lazy(() =>
  import('./pages/TrustPage').then((module) => ({ default: module.TrustPage })),
);
const RunPage = lazy(() =>
  import('./pages/RunPage').then((module) => ({ default: module.RunPage })),
);
const NotFoundPage = lazy(() =>
  import('./pages/NotFoundPage').then((module) => ({ default: module.NotFoundPage })),
);

function Page({ children }: { children: ReactNode }) {
  return (
    <WithMinLoading minMs={800} fallback={<PageLoader />}>
      {children}
    </WithMinLoading>
  );
}

export default function App() {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<Page><HomePage /></Page>} />
        <Route path="platform" element={<Navigate to="/modules" replace />} />
        <Route path="modules" element={<Page><ModulesPage /></Page>} />
        <Route path="pricing" element={<Page><PricingPage /></Page>} />
        <Route path="contact-sales" element={<Page><ContactSalesPage /></Page>} />
        <Route path="checkout/:plan" element={<Page><CheckoutPage /></Page>} />
        <Route path="reset-password" element={<Page><PasswordResetPage /></Page>} />
        <Route path="verify-email" element={<Page><VerifyEmailPage /></Page>} />
        <Route path="account" element={<Page><AccountLayout /></Page>}>
          <Route index element={<Page><AccountOverviewPage /></Page>} />
          <Route path="new" element={<Page><NewAssessmentPage /></Page>} />
          <Route path="reports" element={<Page><AccountReportsPage /></Page>} />
          <Route path="findings" element={<Page><FindingsPage /></Page>} />
          <Route path="assets" element={<Page><AssetsPage /></Page>} />
          <Route path="exceptions" element={<Page><ExceptionsPage /></Page>} />
          <Route path="schedules" element={<Page><SchedulesPage /></Page>} />
          <Route path="audit" element={<Page><AuditPage /></Page>} />
          <Route path="billing" element={<Page><BillingPage /></Page>} />
          <Route path="api" element={<Page><ApiAccessPage /></Page>} />
          <Route path="settings" element={<Page><SettingsPage /></Page>} />
          <Route path="team" element={<Page><TeamPage /></Page>} />
          <Route path="organization" element={<Page><OrganizationPage /></Page>} />
        </Route>
        <Route path="history" element={<Page><HistoryPage /></Page>} />
        <Route path="intelligence" element={<Page><IntelligencePage /></Page>} />
        <Route path="intelligence/:cveId" element={<Page><AdvisoryDetailPage /></Page>} />
        <Route path="docs" element={<Page><DocsIndexPage /></Page>} />
        <Route path="docs/:slug" element={<Page><DocsPage /></Page>} />
        <Route path="mcp" element={<Page><McpPage /></Page>} />
        <Route path="cli" element={<Page><CLIPage /></Page>} />
        <Route path="legal" element={<Page><LegalIndexPage /></Page>} />
        <Route path="legal/:slug" element={<Page><LegalDocumentPage /></Page>} />
        <Route path="trust" element={<Page><TrustPage /></Page>} />
        <Route path="runs/:id" element={<Page><RunPage /></Page>} />
        <Route path="*" element={<Page><NotFoundPage /></Page>} />
      </Route>
    </Routes>
  );
}
