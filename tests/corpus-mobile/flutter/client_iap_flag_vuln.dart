// Intentionally vulnerable fixture for mobile-guard evaluation only.
bool hasProEntitlement(Map<String, dynamic> localReceipt) {
  return localReceipt['isPremium'] == true;
}
