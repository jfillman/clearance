package hcprun

// Running is whether Run has taken its context.
func (s *Service) Running() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.base != nil
}
