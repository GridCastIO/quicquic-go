module bbrdraft07campaignaids

// Keeps these finite #1809 aids out of the root module's ./... packages.
// build.py copies them into exported campaign modules; nothing builds them here.

go 1.27
