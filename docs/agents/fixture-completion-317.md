# TestListenAddr fixture completion (#317)

## Conditions

The root [listener tests](../../server_test.go) own the transport created by a successful, idle `ListenAddr` fixture. Close the listener and wait for `(*Transport)(ln.baseServer.tr).listening` to close before fixture cleanup returns. The channel witnesses receive-loop completion. A bounded watchdog reports a stuck loop. Closing the socket or waiting a fixed duration cannot establish that the loop has exited.

Preserve the real `ListenAddr` call, its address-error assertions and the process-wide goroutine observer used by `TestDial`. This fixture obligation leaves public listener behavior, caller-owned sockets and incoming-storage ownership unchanged.

## Example

`TestListenAddrFixtureStopsTransport` creates the fixture in a child test and checks the completion channel immediately after the child returns. Waiting again in the parent would hide a missing cleanup join. The check covers this fixture only.

See the [diagnosis for issue #317](https://github.com/the-sarge/quic-go-fast/issues/317#issuecomment-5673120889) and [fixture evidence](../audits/fixture-completion-317/README.md). Attribution of the original hosted failure remains an inference.
