#pragma once

namespace medhe::ml {

double sigmoid(double value);

// Cubic approximation for inputs in [-4, 4], suitable for polynomial HE experiments.
double polynomial_sigmoid(double value);

}