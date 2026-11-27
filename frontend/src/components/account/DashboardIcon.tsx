import type { ComponentType } from 'react';
import type { Icon } from '@phosphor-icons/react';
import {
  Bug,
  Buildings,
  CalendarCheck,
  CaretRight,
  CheckCircle,
  CreditCard,
  EnvelopeSimple,
  Files,
  Gauge,
  Gear,
  Globe,
  Info,
  Key,
  Plugs,
  Plus,
  Scroll,
  SealCheck,
  ShieldCheck,
  SignOut,
  Target,
  UserCircle,
  Users,
  WarningCircle,
} from '@phosphor-icons/react';
import { cn } from '../../lib/utils';

const icons = {
  Bug,
  Buildings,
  CalendarCheck,
  CaretRight,
  CheckCircle,
  CreditCard,
  EnvelopeSimple,
  Files,
  Gauge,
  Gear,
  Globe,
  Info,
  Key,
  Plugs,
  Plus,
  Scroll,
  SealCheck,
  ShieldCheck,
  SignOut,
  Target,
  UserCircle,
  Users,
  WarningCircle,
} satisfies Record<string, Icon>;

export type DashboardIconName = keyof typeof icons;

export function DashboardIcon({
  name,
  className,
}: {
  name: DashboardIconName;
  className?: string;
}) {
  const Component: ComponentType<{ className?: string; weight?: 'light' | 'regular' }> = icons[name];
  return <Component className={cn('h-4 w-4 shrink-0', className)} weight="regular" aria-hidden="true" />;
}
