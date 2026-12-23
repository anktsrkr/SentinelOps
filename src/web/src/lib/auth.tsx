import { createContext, useContext, useEffect, type ReactNode } from 'react';
import { ClerkProvider, SignInButton, UserButton, useAuth, useUser } from '@clerk/react';
import { env } from './env';
import { apiClient } from '../api';
import { LiveSentinelOpsClient } from '../api/liveClient';

export interface OperatorAuthState {
  clerkConfigured: boolean;
  isLoaded: boolean;
  isSignedIn: boolean;
  actorLabel: string;
  userId: string | null;
}

const defaultUnconfiguredState: OperatorAuthState = {
  clerkConfigured: false,
  isLoaded: true,
  isSignedIn: false,
  actorLabel: 'anonymous',
  userId: null,
};

const OperatorAuthContext = createContext<OperatorAuthState>(defaultUnconfiguredState);

function ClerkAuthBridge({ children }: { children: ReactNode }) {
  const { isLoaded, isSignedIn, userId, getToken } = useAuth();
  const { user } = useUser();

  useEffect(() => {
    if (apiClient instanceof LiveSentinelOpsClient) {
      apiClient.setTokenGetter(() => getToken());
    }
  }, [getToken]);

  const email = user?.primaryEmailAddress?.emailAddress;
  const actorLabel = email ?? user?.fullName ?? userId ?? 'operator';

  const state: OperatorAuthState = {
    clerkConfigured: true,
    isLoaded,
    isSignedIn: Boolean(isLoaded && isSignedIn),
    actorLabel,
    userId: userId ?? null,
  };

  return <OperatorAuthContext.Provider value={state}>{children}</OperatorAuthContext.Provider>;
}

const clerkAppearance = {
  variables: {
    colorPrimary: '#D94414',
    colorBackground: '#FAF8F4',
    colorInputBackground: '#F2EFE9',
    colorInputText: '#1C1A17',
    colorText: '#1C1A17',
    colorTextSecondary: '#5E584E',
    colorDanger: '#B42323',
    colorSuccess: '#156E52',
    borderRadius: '2px',
    fontFamily: '"Schibsted Grotesk", ui-sans-serif, system-ui, sans-serif',
  },
  elements: {
    card: 'border border-[#D2CBC0] shadow-none bg-[#FAF8F4]',
    headerTitle: 'font-semibold tracking-tight text-[#1C1A17]',
    formButtonPrimary:
      'bg-[#D94414] hover:bg-[#BD390F] text-[#FAF8F4] rounded-[2px] shadow-none font-medium',
    formFieldInput:
      'border-[#D2CBC0] rounded-[2px] bg-[#FAF8F4] text-[#1C1A17] focus:border-[#1C1A17]',
    socialButtonsBlockButton:
      'border border-[#D2CBC0] rounded-[2px] bg-[#F2EFE9] text-[#1C1A17] hover:bg-[#E7E2D8]',
    footerActionLink: 'text-[#D94414] hover:text-[#BD390F]',
  },
};

export function OperatorAuthProvider({ children }: { children: ReactNode }) {
  if (!env.clerkPublishableKey) {
    return (
      <OperatorAuthContext.Provider value={defaultUnconfiguredState}>
        {children}
      </OperatorAuthContext.Provider>
    );
  }

  return (
    <ClerkProvider publishableKey={env.clerkPublishableKey} appearance={clerkAppearance}>
      <ClerkAuthBridge>{children}</ClerkAuthBridge>
    </ClerkProvider>
  );
}

export function useOperatorAuth(): OperatorAuthState {
  return useContext(OperatorAuthContext);
}

export function OperatorSignInButton({
  className,
  children,
}: {
  className?: string;
  children: ReactNode;
}) {
  const { clerkConfigured } = useOperatorAuth();
  if (!clerkConfigured) {
    return (
      <span
        className={className}
        title="VITE_CLERK_PUBLISHABLE_KEY is not configured — running read-only."
      >
        {children}
      </span>
    );
  }

  return (
    <SignInButton mode="modal">
      <button type="button" className={className}>
        {children}
      </button>
    </SignInButton>
  );
}

export function OperatorUserControl() {
  const { clerkConfigured, isLoaded, isSignedIn, actorLabel } = useOperatorAuth();

  if (!clerkConfigured) {
    return (
      <span className="status-chip bg-[#E4EEF2] border-[#2B5B73]/40 text-[#2B5B73]">
        <span className="status-pip bg-[#2B5B73]" />
        KEY UNSET · READ-ONLY
      </span>
    );
  }

  if (!isLoaded) {
    return <span className="micro-label px-2">AUTH INIT…</span>;
  }

  if (!isSignedIn) {
    return (
      <SignInButton mode="modal">
        <button
          type="button"
          className="cursor-pointer inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[2px] border border-[#1C1A17] bg-[#1C1A17] text-[#FAF8F4] text-[11px] font-display font-semibold tracking-[0.06em] uppercase hover:bg-[#D94414] hover:border-[#D94414] transition-colors"
        >
          SIGN IN
        </button>
      </SignInButton>
    );
  }

  return (
    <div className="inline-flex items-center gap-2 pl-2 border-l border-[#D2CBC0]">
      <span className="hidden xl:inline font-mono text-[10px] text-[#5E584E] max-w-[160px] truncate">
        {actorLabel}
      </span>
      <UserButton
        appearance={{
          elements: {
            avatarBox: 'w-6 h-6 rounded-[2px] border border-[#1C1A17]',
          },
        }}
      />
    </div>
  );
}
