// src/display/core/fd_io.hpp -- a string into an fd, or out of one, without
// holding up the compositor (clipboard transfers).
#pragma once

#include "../wire/wire.hpp"
#include "loop.hpp"

#include <functional>
#include <string>

namespace lx::display {

void write_all(EventLoop& loop, wire::Fd fd, std::string data);                              // then closed
void read_all(EventLoop& loop, wire::Fd fd, std::function<void(std::string)> done);          // to its end

}  // namespace lx::display
