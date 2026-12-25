import {
  ChevronRight,
  Copy,
  Download,
  Eye,
  EyeOff,
  File as FileIcon,
  Folder,
  FolderOpen,
  FolderPlus,
  Home,
  KeyRound,
  Lock,
  LogOut,
  MoreVertical,
  Plus,
  Search,
  Settings,
  Shield,
  Star,
  Terminal,
  Trash2,
  Upload,
  X,
} from 'lucide-react';

export function LockleafBrand({
  size = 'md',
  showTagline = false,
}: {
  size?: 'sm' | 'md' | 'lg';
  showTagline?: boolean;
}) {
  return (
    <div className={`ll-brand ll-brand-${size}`}>
      <span className="ll-wordmark">
        lockleaf<span className="ll-wordmark-mark" aria-hidden="true" />
      </span>
      {showTagline && <span className="ll-tagline">YOUR PRIVATE DIGITAL VAULT</span>}
    </div>
  );
}

export function LockleafLogo({ size = 28 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" fill="none" aria-hidden="true">
      <rect x="2" y="2" width="28" height="28" rx="4" fill="#151515" stroke="#292929" strokeWidth="1.5" />
      <rect x="11" y="13" width="10" height="8" rx="1.5" stroke="#F5F5F5" strokeWidth="1.5" />
      <path d="M13 13V10.5C13 8.84 14.34 7.5 16 7.5C17.66 7.5 19 8.84 19 10.5V13" stroke="#F5F5F5" strokeWidth="1.5" />
      <rect x="14.75" y="16" width="2.5" height="2.5" fill="#E53946" />
    </svg>
  );
}

export function StarIcon({ filled }: { filled: boolean }) {
  return (
    <Star
      size={16}
      strokeWidth={1.6}
      fill={filled ? '#E53946' : 'none'}
      color={filled ? '#E53946' : 'currentColor'}
      aria-hidden="true"
    />
  );
}

export function SearchIcon({ size = 16 }: { size?: number }) {
  return <Search size={size} strokeWidth={1.6} aria-hidden="true" />;
}

export function LockIcon({ size = 16 }: { size?: number }) {
  return <Lock size={size} strokeWidth={1.6} aria-hidden="true" />;
}

export function PlusIcon({ size = 16 }: { size?: number }) {
  return <Plus size={size} strokeWidth={1.8} aria-hidden="true" />;
}

export function MoreDotsIcon({ size = 16 }: { size?: number }) {
  return <MoreVertical size={size} strokeWidth={1.6} aria-hidden="true" />;
}

export {
  ChevronRight,
  Copy,
  Download,
  Eye,
  EyeOff,
  FileIcon,
  Folder,
  FolderOpen,
  FolderPlus,
  Home,
  KeyRound,
  Lock,
  LogOut,
  MoreVertical,
  Plus,
  Search,
  Settings,
  Shield,
  Star,
  Terminal,
  Trash2,
  Upload,
  X,
};
