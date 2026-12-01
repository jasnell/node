// Copyright 2026 the V8 project authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// Iterator transfer prototype: where [[IterationLockCount]] lives.

#ifndef V8_OBJECTS_ITERATION_LOCK_INL_H_
#define V8_OBJECTS_ITERATION_LOCK_INL_H_

#include "src/objects/instance-type-inl.h"
#include "src/objects/js-array.h"
#include "src/objects/js-collection-iterator.h"
#include "src/objects/js-generator.h"
#include "src/objects/js-iterator-helpers.h"
#include "src/objects/js-objects.h"
#include "src/objects/tagged-field-inl.h"

namespace v8 {
namespace internal {

// The count saturates here and then never changes again (the iterator stays
// locked for good). Fits in a Smi on every configuration.
constexpr int kMaxIterationLockCount = 1 << 30;

// Offset of the [[IterationLockCount]] field for iterator types that can be
// transferred, or -1. Only transferable iterators need a count: locking any
// other object is a no-op, since nothing can observe it.
inline int IterationLockCountOffset(InstanceType type) {
  if (InstanceTypeChecker::IsJSArrayIterator(type)) {
    return offsetof(JSArrayIterator, iteration_lock_count_);
  }
  if (InstanceTypeChecker::IsJSGeneratorObject(type)) {
    return offsetof(JSGeneratorObject, iteration_lock_count_);
  }
  if (InstanceTypeChecker::IsJSStringIterator(type)) {
    return offsetof(JSStringIterator, iteration_lock_count_);
  }
  if (InstanceTypeChecker::IsJSCollectionIterator(type)) {
    return offsetof(JSCollectionIterator, iteration_lock_count_);
  }
  if (InstanceTypeChecker::IsJSIteratorHelper(type)) {
    return offsetof(JSIteratorHelper, iteration_lock_count_);
  }
  return -1;
}

inline int GetIterationLockCountAt(Tagged<HeapObject> object, int offset) {
  return TaggedField<Smi>::load(object, offset).value();
}

inline void SetIterationLockCountAt(Tagged<HeapObject> object, int offset,
                                    int count) {
  TaggedField<Smi>::store(object, offset, Smi::FromInt(count));
}

}  // namespace internal
}  // namespace v8

#endif  // V8_OBJECTS_ITERATION_LOCK_INL_H_
