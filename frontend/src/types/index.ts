export type ItemKind = 'Login' | 'Secure Note' | 'Credit Card' | 'Identity' | 'API Key' | 'Wi-Fi Password'
export type PasswordHistoryEntry = { password: string; savedAt: string }
export type VaultItem = {
  id: string; title: string; kind: ItemKind; domain?: string; username?: string; password?: string; notes?: string
  favorite: boolean; createdAt?: string; updated: string; passwordHistory?: PasswordHistoryEntry[]; color: string; icon: string; tags: string[]; trashed?: boolean; trashedAt?: string; archived?: boolean; folder?: string
}
export type Section = 'All Items' | 'Favorites' | 'Recently Used' | 'Archived' | 'Logins' | 'Secure Notes' | 'Credit Cards' | 'Identities' | 'API Keys' | 'Wi-Fi Passwords' | 'Trash' | 'Security' | 'Settings' | 'Generator'
