export type ItemKind = 'Login' | 'Secure Note' | 'Card' | 'Identity' | 'API Key' | 'Wi-Fi Password'
export type CardType = 'Credit' | 'Debit'
export type PasswordHistoryEntry = { password: string; savedAt: string }
export type VaultItem = {
  id: string; title: string; kind: ItemKind; domain?: string; username?: string; password?: string; notes?: string
  favorite: boolean; createdAt?: string; updated: string; passwordHistory?: PasswordHistoryEntry[]; color: string; icon: string; tags: string[]; trashed?: boolean; trashedAt?: string; archived?: boolean; folder?: string
  totpSecret?: string
  cardType?: CardType; cardholderName?: string; cardNumber?: string; cardBrand?: string; expiryMonth?: string; expiryYear?: string; billingAddress?: string; cvv?: string
  firstName?: string; middleName?: string; lastName?: string; dateOfBirth?: string; phone?: string; email?: string
  addressLine1?: string; addressLine2?: string; city?: string; region?: string; postalCode?: string; country?: string
  passportNumber?: string; driversLicenseNumber?: string; nationalIdNumber?: string
  keyName?: string; serviceHost?: string; environment?: string; scopes?: string; expiresAt?: string
  networkName?: string; wifiSecurity?: string; routerName?: string; routerAdminUrl?: string; routerAdminUsername?: string; routerAdminPassword?: string
}
export type Section = 'All Items' | 'Favorites' | 'Recently Used' | 'Archived' | 'Logins' | 'Secure Notes' | 'Cards' | 'Identities' | 'API Keys' | 'Wi-Fi Passwords' | 'Trash' | 'Security' | 'Settings' | 'Generator'
