// Intentionally vulnerable evaluation fixture (MIT). Never deploy.
package corpusvuln

type CheckoutPayload struct {
	UnitPrice int64
	Quantity  int64
}

func computeOrderTotal(p CheckoutPayload) int64 {
	return p.UnitPrice * p.Quantity
}
