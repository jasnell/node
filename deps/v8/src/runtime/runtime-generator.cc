// Copyright 2014 the V8 project authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "src/builtins/builtins-utils-inl.h"
#include "src/execution/execution.h"
#include "src/execution/protectors-inl.h"
#include "src/heap/factory.h"
#include "src/heap/heap-inl.h"
#include "src/objects/bytecode-array-inl.h"
#include "src/objects/js-array-inl.h"
#include "src/objects/js-collection-inl.h"
#include "src/objects/js-generator-inl.h"
#include "src/objects/iteration-lock-inl.h"
#include "src/objects/js-iterator-helpers-inl.h"
#include "src/objects/js-objects-inl.h"
#include "src/objects/lookup.h"
#include "src/objects/property-descriptor.h"
#include "src/objects/js-proxy-inl.h"

namespace v8 {
namespace internal {

RUNTIME_FUNCTION(Runtime_AsyncFunctionAwait) {
  // Runtime call is implemented in InterpreterIntrinsics and lowered in
  // JSIntrinsicLowering
  UNREACHABLE();
}

RUNTIME_FUNCTION(Runtime_AsyncFunctionEnter) {
  // Runtime call is implemented in InterpreterIntrinsics and lowered in
  // JSIntrinsicLowering
  UNREACHABLE();
}

RUNTIME_FUNCTION(Runtime_AsyncFunctionReject) {
  // Runtime call is implemented in InterpreterIntrinsics and lowered in
  // JSIntrinsicLowering
  UNREACHABLE();
}

RUNTIME_FUNCTION(Runtime_AsyncFunctionResolve) {
  // Runtime call is implemented in InterpreterIntrinsics and lowered in
  // JSIntrinsicLowering
  UNREACHABLE();
}

RUNTIME_FUNCTION(Runtime_CreateJSGeneratorObject) {
  HandleScope scope(isolate);
  DCHECK_EQ(2, args.length());
  DirectHandle<JSFunction> function = args.at<JSFunction>(0);
  DirectHandle<JSAny> receiver = args.at<JSAny>(1);
  CHECK_IMPLIES(IsAsyncFunction(function->shared()->kind()),
                IsAsyncGeneratorFunction(function->shared()->kind()));
  CHECK(IsResumableFunction(function->shared()->kind()));

  // Underlying function needs to have bytecode available.
  DCHECK(function->shared()->HasBytecodeArray());
  int length;
  {
    // TODO(40931165): load bytecode array from function's dispatch table entry
    // when available instead of shared function info.
    Tagged<BytecodeArray> bytecode =
        function->shared()->GetBytecodeArray(isolate);

    length = bytecode->parameter_count_without_receiver() +
             bytecode->register_count();
  }
  DirectHandle<FixedArray> parameters_and_registers =
      isolate->factory()->NewFixedArray(length);

  DirectHandle<JSGeneratorObject> generator =
      isolate->factory()->NewJSGeneratorObject(function);
  DisallowGarbageCollection no_gc;
  Tagged<JSGeneratorObject> raw_generator = *generator;
  raw_generator->set_function(*function);
  raw_generator->set_context(isolate->context());
  raw_generator->set_receiver(*receiver);
  raw_generator->set_parameters_and_registers(*parameters_and_registers);
  raw_generator->set_resume_mode(JSGeneratorObject::ResumeMode::kNext);
  raw_generator->set_iteration_lock_count(0);
  raw_generator->set_continuation(JSGeneratorObject::kGeneratorExecuting);
  if (IsJSAsyncGeneratorObject(raw_generator)) {
    Cast<JSAsyncGeneratorObject>(raw_generator)->set_is_awaiting(0);
  }
  return raw_generator;
}

RUNTIME_FUNCTION(Runtime_GeneratorClose) {
  // Runtime call is implemented in InterpreterIntrinsics and lowered in
  // JSIntrinsicLowering
  UNREACHABLE();
}

RUNTIME_FUNCTION(Runtime_GeneratorGetFunction) {
  HandleScope scope(isolate);
  DCHECK_EQ(1, args.length());
  DirectHandle<JSGeneratorObject> generator = args.at<JSGeneratorObject>(0);

  return generator->function();
}

RUNTIME_FUNCTION(Runtime_AsyncGeneratorAwait) {
  // Runtime call is implemented in InterpreterIntrinsics and lowered in
  // JSIntrinsicLowering
  UNREACHABLE();
}

RUNTIME_FUNCTION(Runtime_AsyncGeneratorResolve) {
  // Runtime call is implemented in InterpreterIntrinsics and lowered in
  // JSIntrinsicLowering
  UNREACHABLE();
}

RUNTIME_FUNCTION(Runtime_AsyncGeneratorReject) {
  // Runtime call is implemented in InterpreterIntrinsics and lowered in
  // JSIntrinsicLowering
  UNREACHABLE();
}

RUNTIME_FUNCTION(Runtime_AsyncGeneratorYieldWithAwait) {
  // Runtime call is implemented in InterpreterIntrinsics and lowered in
  // JSIntrinsicLowering
  UNREACHABLE();
}

RUNTIME_FUNCTION(Runtime_GeneratorGetResumeMode) {
  // Runtime call is implemented in InterpreterIntrinsics and lowered in
  // JSIntrinsicLowering
  UNREACHABLE();
}

RUNTIME_FUNCTION(Runtime_GeneratorYieldResult) {
  // Runtime call is implemented in InterpreterIntrinsics and lowered in
  // JSIntrinsicLowering
  UNREACHABLE();
}


// ---------------------------------------------------------------------------
// Iterator transfer prototype.
// ---------------------------------------------------------------------------

namespace {

// Async-from-sync wrappers are never exposed to user code; the lock goes on
// the underlying sync iterator instead.
Tagged<Object> IterationLockTarget(Tagged<Object> iterator) {
  if (IsJSAsyncFromSyncIterator(iterator)) {
    return Cast<JSAsyncFromSyncIterator>(iterator)->sync_iterator();
  }
  return iterator;
}

// Built-in transferable iterators have a real [[IterationLockCount]] field.
int IterationLockOffset(Tagged<Object> object) {
  if (!IsHeapObject(object)) return -1;
  return IterationLockCountOffset(
      Cast<HeapObject>(object)->map()->instance_type());
}

// Every other iterator (user-defined ones, and built-ins without a field such
// as Iterator.from wrappers) keeps its count in a private-symbol property, so
// that transfer() can still refuse while a consumer holds the lock before it
// calls the iterator's Symbol.iteratorTransfer hook.
int GetSideLockCount(Isolate* isolate, DirectHandle<JSReceiver> object) {
  LookupIterator it(isolate, object,
                    isolate->factory()->iteration_lock_count_symbol(), object,
                    LookupIterator::OWN_SKIP_INTERCEPTOR);
  DirectHandle<Object> value = Object::GetProperty(&it).ToHandleChecked();
  return IsSmi(*value) ? Smi::ToInt(*value) : 0;
}

void SetSideLockCount(Isolate* isolate, DirectHandle<JSReceiver> object,
                      int count) {
  if (IsJSProxy(*object)) {
    // Private symbols on proxies live in the proxy itself and never reach the
    // handler's traps.
    PropertyDescriptor desc;
    desc.set_value(direct_handle(Smi::FromInt(count), isolate));
    desc.set_writable(true);
    desc.set_enumerable(false);
    desc.set_configurable(true);
    CHECK(JSProxy::SetPrivateSymbol(
              isolate, Cast<JSProxy>(object),
              isolate->factory()->iteration_lock_count_symbol(), &desc,
              Just(kThrowOnError))
              .FromJust());
    return;
  }
  LookupIterator it(isolate, object,
                    isolate->factory()->iteration_lock_count_symbol(), object,
                    LookupIterator::OWN_SKIP_INTERCEPTOR);
  CHECK(Object::SetProperty(&it, direct_handle(Smi::FromInt(count), isolate),
                            StoreOrigin::kNamed, Just(kThrowOnError))
            .FromJust());
}

int GetIterationLockCount(Isolate* isolate, DirectHandle<JSReceiver> object) {
  int offset = IterationLockOffset(*object);
  if (offset >= 0) return GetIterationLockCountAt(*object, offset);
  return GetSideLockCount(isolate, object);
}

// Whether {object} might have a Symbol.iteratorTransfer hook, decided without running
// user code: any own or inherited property counts, and so does reaching a
// proxy, interceptor or access check along the prototype chain.
bool MayHaveTransferHook(Isolate* isolate, DirectHandle<JSReceiver> object) {
  if (Protectors::IsNoTransferHookIntact(isolate) && !IsJSProxy(*object)) {
    return false;
  }
  // Iterator.from wrappers forward transfer() to the wrapped iterator's hook.
  if (IsJSValidIteratorWrapper(*object)) {
    DirectHandle<JSReceiver> underlying(
        Cast<JSValidIteratorWrapper>(*object)->underlying_object(), isolate);
    return MayHaveTransferHook(isolate, underlying);
  }
  LookupIterator it(isolate, object, isolate->factory()->iterator_transfer_symbol(),
                    object);
  return it.state() != LookupIterator::NOT_FOUND;
}

void ChangeCount(Isolate* isolate, Tagged<Object> target, int delta) {
  int offset = IterationLockOffset(target);
  if (offset >= 0) {
    DisallowGarbageCollection no_gc;
    Tagged<HeapObject> object = Cast<HeapObject>(target);
    int count = GetIterationLockCountAt(object, offset);
    // Invariant: every release is paired with an earlier acquire.
    if (delta < 0) CHECK_GT(count, 0);
    // Saturate: once at the maximum, the count never changes again.
    if (count < kMaxIterationLockCount) {
      SetIterationLockCountAt(object, offset, count + delta);
    }
    return;
  }
  HandleScope scope(isolate);
  DirectHandle<JSReceiver> object(Cast<JSReceiver>(target), isolate);
  int count = GetSideLockCount(isolate, object);
  if (delta < 0) CHECK_GT(count, 0);
  if (count < kMaxIterationLockCount) {
    SetSideLockCount(isolate, object, count + delta);
  }
}

}  // namespace

// Returns the Lock Record: the object whose count was incremented, or
// undefined if nothing was locked (not an iterator that can be transferred,
// such as a user-defined iterator without a Symbol.iteratorTransfer hook).
RUNTIME_FUNCTION(Runtime_IterationLockAcquire) {
  HandleScope scope(isolate);
  DCHECK_EQ(1, args.length());
  Tagged<Object> target = IterationLockTarget(args[0]);
  if (!IsJSReceiver(target)) return ReadOnlyRoots(isolate).undefined_value();
  DirectHandle<JSReceiver> object(Cast<JSReceiver>(target), isolate);
  if (IterationLockOffset(*object) < 0 && !MayHaveTransferHook(isolate, object)) {
    return ReadOnlyRoots(isolate).undefined_value();
  }
  ChangeCount(isolate, *object, 1);
  return *object;
}

// Takes the Lock Record returned by the matching acquire.
RUNTIME_FUNCTION(Runtime_IterationLockRelease) {
  HandleScope scope(isolate);
  DCHECK_EQ(1, args.length());
  Tagged<Object> record = args[0];
  if (IsUndefined(record)) return ReadOnlyRoots(isolate).undefined_value();
  ChangeCount(isolate, record, -1);
  return ReadOnlyRoots(isolate).undefined_value();
}

namespace {

bool IsTransferableIterator(Tagged<JSObject> object) {
  return (IsJSGeneratorObject(object) && !IsJSAsyncFunctionObject(object)) ||
         IsJSArrayIterator(object) || IsJSStringIterator(object) ||
         IsJSMapIterator(object) || IsJSSetIterator(object) ||
         IsJSIteratorHelper(object);
}

bool IsActiveIterator(Tagged<JSObject> object) {
  if (IsJSGeneratorObject(object)) {
    Tagged<JSGeneratorObject> gen = Cast<JSGeneratorObject>(object);
    if (gen->is_executing()) return true;
    if (IsJSAsyncGeneratorObject(object)) {
      Tagged<JSAsyncGeneratorObject> agen = Cast<JSAsyncGeneratorObject>(gen);
      if (!IsUndefined(agen->queue()) || agen->is_awaiting()) return true;
    }
    return false;
  }
  if (IsJSIteratorHelper(object)) {
    return Cast<JSIteratorHelper>(object)->state() ==
           JSIteratorHelperState::kExecuting;
  }
  return false;
}

// The generator's bytecode keeps the generator object in a register
// (.generator_object), which is saved in parameters_and_registers while
// suspended. Point the copy's register file at the copy, so that the resumed
// generator suspends into the new object rather than the original.
void RetargetGeneratorSelfReference(Isolate* isolate,
                                    DirectHandle<JSGeneratorObject> original,
                                    DirectHandle<JSGeneratorObject> copy) {
  Handle<FixedArray> registers(original->parameters_and_registers(),
                                     isolate);
  DirectHandle<FixedArray> new_registers =
      isolate->factory()->CopyFixedArray(registers);
  copy->set_parameters_and_registers(*new_registers);

  if (!copy->is_suspended()) return;  // Closed: nothing will resume.
  Tagged<BytecodeArray> bytecode =
      copy->function()->shared()->GetBytecodeArray(isolate);
  interpreter::Register reg =
      bytecode->incoming_new_target_or_generator_register();
  CHECK(reg.is_valid());
  int index = bytecode->parameter_count_without_receiver() + reg.index();
  CHECK_LT(static_cast<uint32_t>(index), new_registers->length().value());
  CHECK_EQ(new_registers->get(index), *original);
  new_registers->set(index, *copy);
}

// Puts the original into its finished state, using the same representation
// the iterator's own next() uses for exhaustion.
void CloseTransferredIterator(Isolate* isolate,
                              DirectHandle<JSObject> original) {
  Factory* factory = isolate->factory();
  if (IsJSGeneratorObject(*original)) {
    Cast<JSGeneratorObject>(*original)->set_continuation(
        JSGeneratorObject::kGeneratorClosed);
  } else if (IsJSArrayIterator(*original)) {
    DirectHandle<JSArray> empty = factory->NewJSArray(0);
    Tagged<JSArrayIterator> it = Cast<JSArrayIterator>(*original);
    it->set_iterated_object(*empty);
    it->set_next_index(Smi::zero());
  } else if (IsJSStringIterator(*original)) {
    Tagged<JSStringIterator> it = Cast<JSStringIterator>(*original);
    it->set_string(ReadOnlyRoots(isolate).empty_string());
    it->set_index(0);
  } else if (IsJSMapIterator(*original)) {
    Tagged<JSMapIterator> it = Cast<JSMapIterator>(*original);
    it->set_table(ReadOnlyRoots(isolate).empty_ordered_hash_map());
    it->set_index(Smi::zero());
  } else if (IsJSSetIterator(*original)) {
    Tagged<JSSetIterator> it = Cast<JSSetIterator>(*original);
    it->set_table(ReadOnlyRoots(isolate).empty_ordered_hash_set());
    it->set_index(Smi::zero());
  } else if (IsJSIteratorHelper(*original)) {
    // A completed helper reports done and does not close its underlying
    // iterator from return(); that now belongs to the copy.
    Cast<JSIteratorHelper>(*original)->set_state(
        JSIteratorHelperState::kCompleted);
  } else {
    UNREACHABLE();
  }
}

}  // namespace

// Iterator.prototype.transfer / %AsyncIteratorPrototype%.transfer
namespace {

// Calls iterator[Symbol.iteratorTransfer](). Throws "unsupported" if there is no hook,
// and a TypeError unless the hook returns an object other than the receiver.
MaybeDirectHandle<Object> CallTransferHook(Isolate* isolate,
                                           DirectHandle<JSReceiver> iterator) {
  DirectHandle<Object> hook;
  ASSIGN_RETURN_ON_EXCEPTION(
      isolate, hook,
      Object::GetMethod(isolate, iterator,
                        isolate->factory()->iterator_transfer_symbol()));
  if (IsUndefined(*hook)) {
    THROW_NEW_ERROR(
        isolate, NewTypeError(MessageTemplate::kIteratorTransferUnsupported));
  }
  DirectHandle<Object> result;
  ASSIGN_RETURN_ON_EXCEPTION(
      isolate, result, Execution::Call(isolate, hook, iterator, {}));
  if (!IsJSReceiver(*result) || *result == *iterator) {
    THROW_NEW_ERROR(isolate,
                    NewTypeError(MessageTemplate::kIteratorTransferHookResult));
  }
  return result;
}

// Iterator.from(obj) wraps an iterator that doesn't inherit from
// Iterator.prototype. Transferring the wrapper transfers the wrapped iterator
// through its hook and wraps the result.
Tagged<Object> TransferValidIteratorWrapper(
    Isolate* isolate, DirectHandle<JSValidIteratorWrapper> wrapper) {
  DirectHandle<JSReceiver> underlying(wrapper->underlying_object(), isolate);
  DirectHandle<Object> moved;
  ASSIGN_RETURN_FAILURE_ON_EXCEPTION(isolate, moved,
                                     CallTransferHook(isolate, underlying));
  DirectHandle<Object> next;
  ASSIGN_RETURN_FAILURE_ON_EXCEPTION(
      isolate, next,
      JSReceiver::GetProperty(isolate, Cast<JSReceiver>(moved),
                              isolate->factory()->next_string()));
  DirectHandle<Map> map(wrapper->map(), isolate);
  DirectHandle<JSValidIteratorWrapper> copy =
      Cast<JSValidIteratorWrapper>(isolate->factory()->NewJSObjectFromMap(map));
  copy->set_underlying_object(Cast<JSReceiver>(*moved));
  copy->set_underlying_next(Cast<JSAny>(*next));
  return *copy;
}

}  // namespace

BUILTIN(IteratorPrototypeTransfer) {
  HandleScope scope(isolate);
  DirectHandle<Object> receiver = args.receiver();
  if (!IsJSReceiver(*receiver)) {
    THROW_NEW_ERROR_RETURN_FAILURE(
        isolate, NewTypeError(MessageTemplate::kIteratorTransferUnsupported));
  }
  DirectHandle<JSReceiver> iterator = Cast<JSReceiver>(receiver);
  if (GetIterationLockCount(isolate, iterator) > 0) {
    THROW_NEW_ERROR_RETURN_FAILURE(
        isolate, NewTypeError(MessageTemplate::kIteratorTransferLocked));
  }
  if (IsJSValidIteratorWrapper(*iterator)) {
    return TransferValidIteratorWrapper(
        isolate, Cast<JSValidIteratorWrapper>(iterator));
  }
  if (!IsJSObject(*iterator) ||
      !IsTransferableIterator(Cast<JSObject>(*iterator))) {
    // Not a built-in: delegate to the iterator's own Symbol.iteratorTransfer hook.
    DirectHandle<Object> result;
    ASSIGN_RETURN_FAILURE_ON_EXCEPTION(
        isolate, result, CallTransferHook(isolate, iterator));
    return *result;
  }
  DirectHandle<JSObject> original = Cast<JSObject>(iterator);

  if (IsActiveIterator(*original)) {
    THROW_NEW_ERROR_RETURN_FAILURE(
        isolate, NewTypeError(MessageTemplate::kIteratorTransferActive));
  }

  // Allocate the copy from the root of the original's transition tree: same
  // instance type and prototype, but none of the original's own properties
  // (including the lock symbol).
  DirectHandle<Map> original_map(original->map(), isolate);
  DirectHandle<Map> map(original_map->FindRootMap(), isolate);
  DirectHandle<JSObject> copy =
      map->is_dictionary_map()
          ? isolate->factory()->NewSlowJSObjectFromMap(map)
          : isolate->factory()->NewJSObjectFromMap(map);
  if (copy->map()->prototype() != original_map->prototype()) {
    DirectHandle<JSPrototype> proto(original_map->prototype(), isolate);
    JSObject::ForceSetPrototype(isolate, copy, proto);
  }

  // Copy the internal slots (everything between the JSObject header and the
  // in-object properties). All of these fields are tagged.
  {
    DisallowGarbageCollection no_gc;
    int header_size = JSObject::GetHeaderSize(*original_map);
    CHECK_EQ(header_size, JSObject::GetHeaderSize(copy->map()));
    int slots = (header_size - JSObject::kHeaderSize) / kTaggedSize;
    isolate->heap()->CopyRange(*copy, copy->RawField(JSObject::kHeaderSize),
                               original->RawField(JSObject::kHeaderSize),
                               slots, UPDATE_WRITE_BARRIER);
  }

  if (IsJSGeneratorObject(*original)) {
    RetargetGeneratorSelfReference(isolate,
                                   Cast<JSGeneratorObject>(original),
                                   Cast<JSGeneratorObject>(copy));
  }
  CloseTransferredIterator(isolate, original);
  return *copy;
}

}  // namespace internal
}  // namespace v8
