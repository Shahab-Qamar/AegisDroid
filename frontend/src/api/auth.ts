// Consumed identity contracts; TypeScript does not validate API or storage JSON.
export type UserRole = 'admin' | 'manager' | 'analyst' | 'readonly';

export interface AuthUser {
    username: string;
    role: UserRole;
}

export interface LoginResponse extends AuthUser {
    access_token: string;
    token_type: 'bearer';
}

export type LoginResult = { ok: true; user: AuthUser } | { ok: false; error: string };

export interface BootstrapStatus {
    active: boolean;
    username: string;
}

export interface AuthResponse extends Response {
    aegisServerError?: boolean;
    aegisNetworkError?: boolean;
    aegisOriginalError?: string;
}
