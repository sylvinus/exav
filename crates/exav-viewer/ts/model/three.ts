/** The chunks of three.js every model is drawn with, for the views and for their `prefetch`. */
export const loadThree = () => Promise.all([import("three"), import("three/examples/jsm/controls/OrbitControls.js")]);
