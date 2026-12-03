// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Modem Host Software
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */
/**
 * @file DeferredActions.h
 * @ingroup host_p25
 */
#if !defined(__P25_DEFERRED_ACTIONS_H__)
#define __P25_DEFERRED_ACTIONS_H__

#include "Defines.h"

#include <functional>
#include <vector>

namespace p25
{
    /**
     * @brief Calls a class makes out of itself (RF and network writes, grant releases, callbacks), collected while
     *  it holds its mutex and run in order once the mutex is released, so that no mutex is held across a call that
     *  can re-enter the class or take another class's mutex.
     */
    typedef std::vector<std::function<void()>> ActionList;

    /**
     * @brief Runs deferred actions in the order they were collected and empties the list; the caller holds no
     *  class mutex.
     * @param[in,out] actions Action list.
     */
    inline void runActions(ActionList& actions)
    {
        for (auto& action : actions) {
            action();
        }

        actions.clear();
    }
} // namespace p25

#endif // __P25_DEFERRED_ACTIONS_H__
