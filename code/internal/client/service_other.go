//go:build !windows && !linux

package client

import "context"

type otherService struct{}

func newPlatformServiceController() serviceController { return &otherService{} }

func (o *otherService) Paths() servicePaths { return servicePaths{} }
func (o *otherService) IsAdmin() (bool, error) {
	return false, errServiceUnsupported
}
func (o *otherService) Elevate(context.Context, elevationRequest) (bool, int, error) {
	return false, 0, errServiceUnsupported
}
func (o *otherService) Probe(context.Context) (serviceState, error) {
	return serviceUnknownAccessDenied, errServiceUnsupported
}
func (o *otherService) Install(context.Context, *commonOptions, bool) error {
	return errServiceUnsupported
}
func (o *otherService) Uninstall(context.Context) error { return errServiceUnsupported }
func (o *otherService) Start(context.Context) error     { return errServiceUnsupported }
func (o *otherService) Stop(context.Context) error      { return errServiceUnsupported }
func (o *otherService) LoadManagedOptions() (*commonOptions, error) {
	return nil, errServiceUnsupported
}
func (o *otherService) ValidateManagedRuntime(context.Context, *commonOptions) error {
	return errServiceUnsupported
}
func (o *otherService) RenderUnit() (string, error) { return "", errServiceUnsupported }
