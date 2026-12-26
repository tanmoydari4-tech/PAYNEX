export type UserRole = 'SUPER_ADMIN' | 'MERCHANT' | 'CUSTOMER';

export type MerchantStatus = 'PENDING' | 'APPROVED' | 'REJECTED' | 'SUSPENDED';

export type OrderStatus =
  | 'CREATED'
  | 'PENDING_VERIFICATION'
  | 'SUCCESSFUL'
  | 'FAILED'
  | 'CANCELLED'
  | 'EXPIRED';

export type TransactionStatus = 'PENDING' | 'SUCCESSFUL' | 'FAILED' | 'REVERSED';

export type RefundStatus =
  | 'REQUESTED'
  | 'APPROVED'
  | 'REJECTED'
  | 'PROCESSING'
  | 'COMPLETED'
  | 'FAILED';

export type PaymentMode = 'TEST' | 'LIVE';

export type CollectionScope = 'PAYNEX_OWN_BUSINESS' | 'MERCHANT_PROVIDER';

export type SecuritySeverity = 'INFO' | 'WARN' | 'HIGH' | 'CRITICAL';

export interface AuthUser {
  id: string;
  email: string;
  fullName: string;
  role: UserRole;
  mfaEnabled: boolean;
  merchantId: string | null;
}

export interface MerchantRecord {
  id: string;
  owner_profile_id: string;
  merchant_code: string;
  business_name: string;
  owner_name: string;
  email: string;
  phone_number: string;
  primary_website_url: string;
  business_category: string;
  business_address: string;
  status: MerchantStatus;
  kyc_verified: number;
  provider_onboarding_complete: number;
  live_mode_requested: number;
  live_mode_enabled: number;
  suspension_reason: string | null;
  rejection_reason: string | null;
  approved_at: string | null;
  created_at: string;
}

export interface MerchantWebsite {
  id: string;
  merchant_id: string;
  domain_url: string;
  display_name: string;
  callback_url: string | null;
  status: 'PENDING' | 'VERIFIED' | 'DISABLED';
  created_at: string;
}

export interface ApiKeyRecord {
  id: string;
  merchant_id: string;
  merchant_name?: string;
  mode: PaymentMode;
  public_key: string;
  secret_key_prefix: string;
  label: string;
  status: 'ACTIVE' | 'ROTATED' | 'REVOKED';
  last_used_at: string | null;
  rotated_at: string | null;
  revoked_at: string | null;
  created_at: string;
}

export interface PaymentOrder {
  id: string;
  order_ref: string;
  merchant_id: string;
  merchant_name?: string;
  mode: PaymentMode;
  collection_scope: CollectionScope;
  amount_inr: number;
  currency: 'INR';
  customer_name: string;
  customer_email: string;
  customer_phone: string | null;
  description: string | null;
  callback_url: string | null;
  payment_reference: string;
  status: OrderStatus;
  expires_at: string;
  verified_at: string | null;
  created_at: string;
}

export interface PaymentTransaction {
  id: string;
  order_id: string;
  order_ref?: string;
  merchant_id: string;
  merchant_name?: string;
  mode: PaymentMode;
  channel: 'MANUAL_UPI' | 'AUTHORIZED_PROVIDER';
  utr_reference: string | null;
  provider_transaction_id: string | null;
  submitted_amount_inr: number;
  verified_amount_inr: number | null;
  payment_date: string;
  has_screenshot: number;
  screenshot_mime: string | null;
  status: TransactionStatus;
  reconciled: number;
  created_at: string;
  order_amount_inr?: number;
  customer_name?: string;
}

export interface CentralUpiConfig {
  id: string;
  upi_id: string;
  display_name: string;
  instructions: string;
  min_amount_inr: number;
  max_amount_inr: number;
  qr_image_data_url: string | null;
  is_active: number;
  updated_at: string;
}

export interface PaymentProviderRecord {
  id: string;
  provider_code: string;
  display_name: string;
  environment: PaymentMode;
  credentials_configured: number;
  webhook_secret_configured: number;
  auto_verification_enabled: number;
  last_reconciled_at: string | null;
  updated_at: string;
}

export interface WebhookEndpoint {
  id: string;
  merchant_id: string;
  merchant_name?: string;
  url: string;
  signing_secret_prefix: string;
  subscribed_events: string[];
  is_active: number;
  last_delivery_status: number | null;
  last_delivery_at: string | null;
  created_at: string;
}

export interface WebhookEvent {
  id: string;
  event_id: string;
  endpoint_id: string;
  endpoint_url?: string;
  merchant_id: string;
  merchant_name?: string;
  event_type: string;
  payload: string;
  signature_header: string;
  event_timestamp: number;
  delivery_status: 'PENDING' | 'DELIVERED' | 'RETRYING' | 'FAILED';
  attempts: number;
  last_http_status: number | null;
  last_error: string | null;
  delivered_at: string | null;
  created_at: string;
}

export interface RefundRequest {
  id: string;
  refund_ref: string;
  transaction_id: string;
  order_id: string;
  order_ref?: string;
  utr_reference?: string | null;
  merchant_id: string;
  merchant_name?: string;
  amount_inr: number;
  verified_amount_inr?: number | null;
  reason: string;
  status: RefundStatus;
  provider_refund_ref: string | null;
  review_notes: string | null;
  completed_at: string | null;
  created_at: string;
}

export interface SecurityEvent {
  id: string;
  email: string;
  event_type: string;
  severity: SecuritySeverity;
  ip_address: string | null;
  details: string;
  created_at: string;
}

export interface AuditLogEntry {
  id: string;
  actor_role: string;
  action: string;
  entity_type: string;
  entity_id: string;
  summary: string;
  created_at: string;
}

export interface AdminStats {
  totalMerchants: number;
  pendingMerchants: number;
  activeMerchants: number;
  totalOrders: number;
  successfulTransactions: number;
  pendingTransactions: number;
  failedTransactions: number;
  verifiedCollectionInr: number;
  dailySeries: Array<{ date: string; verifiedInr: number; pendingCount: number; orderCount: number }>;
}

export interface CheckoutData {
  order: PaymentOrder;
  merchantDisplayName: string;
  centralUpi: {
    upiId: string;
    displayName: string;
    instructions: string;
    minAmountInr: number;
    maxAmountInr: number;
    customQrDataUrl: string | null;
  } | null;
  upiUri: string | null;
  qrCodeDataUrl: string | null;
  autoVerificationEnabled: boolean;
  latestTransaction: {
    utr_reference: string | null;
    submitted_amount_inr: number;
    payment_date: string;
    status: TransactionStatus;
  } | null;
}

export type AppView =
  | 'landing'
  | 'register'
  | 'login'
  | 'admin'
  | 'merchant'
  | 'checkout'
  | 'docs';
