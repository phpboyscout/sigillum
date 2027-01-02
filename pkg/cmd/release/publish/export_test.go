package publish

// CheckAsClient is exported for tests, because the library's own checks refuse the same releases
// when it is missing.
var CheckAsClient = checkAsClient
