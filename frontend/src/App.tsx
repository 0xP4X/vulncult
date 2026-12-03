import { lazy } from 'react';
import { Navigate, Route, Routes } from 'react-router-dom';
import { Layout } from './components/layout/Layout';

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
const CompliancePage = lazy(() =>
  import('./pages/account/CompliancePage').then((module) => ({ default: module.CompliancePage })),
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
const VerifyPage = lazy(() =>
  import('./pages/VerifyPage').then((module) => ({ default: module.VerifyPage })),
);
const RunPage = lazy(() =>
  import('./pages/RunPage').then((module) => ({ default: module.RunPage })),
);
const NotFoundPage = lazy(() =>
  import('./pages/NotFoundPage').then((module) => ({ default: module.NotFoundPage })),
);


export default function App() {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<HomePage />} />
        <Route path="platform" element={<Navigate to="/modules" replace />} />
        <Route path="modules" element={<ModulesPage />} />
        <Route path="pricing" element={<PricingPage />} />
        <Route path="contact-sales" element={<ContactSalesPage />} />
        <Route path="checkout/:plan" element={<CheckoutPage />} />
        <Route path="reset-password" element={<PasswordResetPage />} />
        <Route path="verify-email" element={<VerifyEmailPage />} />
        <Route path="account" element={<AccountLayout />}>
          <Route index element={<AccountOverviewPage />} />
          <Route path="new" element={<NewAssessmentPage />} />
          <Route path="reports" element={<AccountReportsPage />} />
          <Route path="findings" element={<FindingsPage />} />
          <Route path="assets" element={<AssetsPage />} />
          <Route path="exceptions" element={<ExceptionsPage />} />
          <Route path="schedules" element={<SchedulesPage />} />
          <Route path="compliance" element={<CompliancePage />} />
          <Route path="audit" element={<AuditPage />} />
          <Route path="billing" element={<BillingPage />} />
          <Route path="api" element={<ApiAccessPage />} />
          <Route path="settings" element={<SettingsPage />} />
          <Route path="team" element={<TeamPage />} />
          <Route path="organization" element={<OrganizationPage />} />
        </Route>
        <Route path="history" element={<HistoryPage />} />
        <Route path="intelligence" element={<IntelligencePage />} />
        <Route path="intelligence/:cveId" element={<AdvisoryDetailPage />} />
        <Route path="docs" element={<DocsIndexPage />} />
        <Route path="docs/:slug" element={<DocsPage />} />
        <Route path="mcp" element={<McpPage />} />
        <Route path="cli" element={<CLIPage />} />
        <Route path="legal" element={<LegalIndexPage />} />
        <Route path="legal/:slug" element={<LegalDocumentPage />} />
        <Route path="trust" element={<TrustPage />} />
        <Route path="runs/:id" element={<RunPage />} />
        <Route path="verify/:token" element={<VerifyPage />} />
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
  );
}
