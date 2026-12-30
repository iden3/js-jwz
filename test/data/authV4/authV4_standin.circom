pragma circom 2.1.0;

// Stand-in for the future authV4 circuit. Same public-signal shape as authV3:
// no outputs, three public inputs in the order userID, challenge, GISTRoot.
// Semantics are irrelevant; a few real constraints keep the proof non-trivial.
template AuthV4Standin() {
    signal input userID;
    signal input challenge;
    signal input GISTRoot;

    signal a;
    signal b;
    a <== userID * challenge;
    b <== a * GISTRoot;
    signal c;
    c <== b * b + userID;
}

component main {public [userID, challenge, GISTRoot]} = AuthV4Standin();
