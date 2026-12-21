import { useState } from 'react';
import { Header } from './components/layout/Header';
import { Sidebar } from './components/layout/Sidebar';
import { DashboardProvider, useDashboard } from './context/DashboardContext';
import { AboutPage } from './pages/AboutPage';
import { AgentsPage } from './pages/AgentsPage';
import { AnalyticsPage } from './pages/AnalyticsPage';
import { AuditLogsPage } from './pages/AuditLogsPage';
import { DashboardPage } from './pages/DashboardPage';
import { DelegationGraphPage } from './pages/DelegationGraphPage';
import { IdentityTrustPage } from './pages/IdentityTrustPage';
import { LiveMonitorPage } from './pages/LiveMonitorPage';
import { PermissionsPage } from './pages/PermissionsPage';
import { PolicyEnginePage } from './pages/PolicyEnginePage';
import { ResearchLabPage } from './pages/ResearchLabPage';
import { SecurityAlertsPage } from './pages/SecurityAlertsPage';
import { SettingsPage } from './pages/SettingsPage';

function DashboardShell() {
  const { activePage } = useDashboard();
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const renderPage = () => {
    switch (activePage) {
      case 'dashboard':
        return <DashboardPage />;
      case 'live-monitor':
        return <LiveMonitorPage />;
      case 'agents':
        return <AgentsPage />;
      case 'delegation-graph':
        return <DelegationGraphPage />;
      case 'identity-trust':
        return <IdentityTrustPage />;
      case 'permissions':
        return <PermissionsPage />;
      case 'policy-engine':
        return <PolicyEnginePage />;
      case 'audit-logs':
        return <AuditLogsPage />;
      case 'security-alerts':
        return <SecurityAlertsPage />;
      case 'analytics':
        return <AnalyticsPage />;
      case 'research-lab':
        return <ResearchLabPage />;
      case 'settings':
        return <SettingsPage />;
      case 'about':
        return <AboutPage />;
      default:
        return <DashboardPage />;
    }
  };

  return (
    <div className="flex min-h-screen w-full">
      <Sidebar
        mobileOpen={mobileNavOpen}
        onCloseMobile={() => setMobileNavOpen(false)}
      />
      <div className="flex min-w-0 flex-1 flex-col">
        <Header onOpenMobileNav={() => setMobileNavOpen(true)} />
        <main className="flex-1 px-4 py-4 lg:px-5">{renderPage()}</main>
      </div>
    </div>
  );
}

export default function App() {
  return (
    <DashboardProvider>
      <DashboardShell />
    </DashboardProvider>
  );
}
